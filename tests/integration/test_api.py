"""API and security tests against the real app in demo mode (spec 18.4)."""
import os
import tempfile

import pytest

_tmp = tempfile.mkdtemp()
os.environ.update(FF_DEMO="1", FF_DB=f"{_tmp}/ff.db", FF_CONFIG="/nonexistent", FF_BACKUP_DIR=f"{_tmp}/b")

from fastapi.testclient import TestClient  # noqa: E402

from backend.app import main  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(main.app) as c:
        yield c


def login(c, user="admin", pw="Firewall"):
    r = c.post("/api/auth/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    csrf = c.get("/api/auth/me").json()["csrf"]
    return {"X-CSRF-Token": csrf}


def test_unauthenticated_rejected(client):
    for path in ("/api/overview", "/api/devices", "/api/policies", "/api/settings", "/api/dns/log", "/api/backup"):
        assert client.get(path).status_code == 401, path
    assert client.post("/api/emergency", json={"enabled": True}).status_code == 401


def test_kiosk_only_for_local_or_signed_in(client):
    client.cookies.clear()
    assert client.get("/api/kiosk").status_code == 401


def test_security_headers(client):
    r = client.get("/login")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"


def test_wrong_password_and_rate_limit(client):
    client.cookies.clear()
    main.STATE["limiter"].reset("testclient")
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "admin", "password": "nope"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "Firewall"}).status_code == 429
    main.STATE["limiter"].reset("testclient")


def test_csrf_required(client):
    login(client)
    r = client.post("/api/emergency", json={"enabled": False})
    assert r.status_code == 403
    r = client.post("/api/emergency", json={"enabled": False}, headers={"X-CSRF-Token": "forged"})
    assert r.status_code == 403


def test_default_password_flag_and_change(client):
    h = login(client)
    assert client.get("/api/auth/me").json()["must_change_pw"] is True
    # with the published default password nothing can be changed except the password itself
    r = client.post("/api/emergency", json={"enabled": True}, headers=h)
    assert r.status_code == 403 and "default password" in r.json()["detail"]
    assert client.put("/api/settings", json={}, headers=h).status_code == 403
    assert client.get("/api/devices").status_code == 200          # reading is still fine
    did = client.get("/api/devices").json()[0]["id"]
    assert client.post(f"/api/devices/{did}/verify", headers=h).status_code in (200, 409)   # read-only check allowed
    assert client.post("/api/auth/password", json={"current": "Firewall", "new": "weak"}, headers=h).status_code == 422
    assert client.post("/api/auth/password", json={"current": "Firewall", "new": "Dune-Sunset-42!"}, headers=h).status_code == 200
    assert client.get("/api/auth/me").json()["must_change_pw"] is False
    # restore for later tests
    assert client.post("/api/auth/password", json={"current": "Dune-Sunset-42!", "new": "Palm-Lantern-77"}, headers=h).status_code == 200


def _kid(client):
    return next(d for d in client.get("/api/devices").json() if d["name"] == "Mum's iPad")


def test_malformed_policy_rejected(client):
    h = login(client, pw="Palm-Lantern-77")
    kid = _kid(client)
    bad = [
        {"name": "x", "target_type": "device", "target_id": kid["id"], "action": "rm -rf"},
        {"name": "x", "target_type": "device", "target_id": "nope", "action": "block_internet"},
        {"name": "x", "target_type": "device", "target_id": kid["id"], "action": "block_apps", "apps": ["notanapp"]},
        {"name": "x", "target_type": "all", "action": "block_internet"},
        {"name": "", "target_type": "device", "target_id": kid["id"], "action": "block_internet"},
    ]
    for b in bad:
        assert client.post("/api/policies", json=b, headers=h).status_code in (404, 422), b
    assert client.post("/api/domain-rules", json={"kind": "deny", "domain": "bad domain;", "target_type": "all"},
                       headers=h).status_code == 422


def test_block_rule_is_enforced_and_verified(client):
    h = login(client, pw="Palm-Lantern-77")
    kid = _kid(client)
    r = client.post("/api/policies", json={"name": "Test block", "target_type": "device", "target_id": kid["id"],
                                          "action": "block_internet"}, headers=h)
    assert r.status_code == 200
    rt = main.STATE["rt"]
    rt.reconcile()
    assert rt.effective[kid["id"]]["internet"] == "blocked"
    assert kid["ip"] in [b.get("ip") for b in rt.policyd.state["blocked"]]
    v = client.post(f"/api/devices/{kid['id']}/verify", headers=h).json()
    assert v["verified"] is True
    client.delete(f"/api/policies/{r.json()['id']}", headers=h)
    rt.reconcile()
    assert rt.effective[kid["id"]]["internet"] == "allowed"


def test_pause_and_resume(client):
    h = login(client, pw="Palm-Lantern-77")
    kid = _kid(client)
    r = client.post("/api/overrides", json={"target_type": "device", "target_id": kid["id"], "kind": "pause", "minutes": 45},
                    headers=h)
    assert r.status_code == 200
    assert main.STATE["rt"].effective[kid["id"]]["internet"] == "blocked"
    assert client.delete(f"/api/overrides/{r.json()['id']}", headers=h).status_code == 200
    assert main.STATE["rt"].effective[kid["id"]]["internet"] == "allowed"


def test_protected_device_cannot_be_paused(client):
    h = login(client, pw="Palm-Lantern-77")
    adm = next(d for d in client.get("/api/devices").json() if d["protected"])
    r = client.post("/api/overrides", json={"target_type": "device", "target_id": adm["id"], "kind": "pause", "minutes": 5},
                    headers=h)
    assert r.status_code == 400


def test_viewer_cannot_change_policy(client):
    h = login(client, pw="Palm-Lantern-77")
    assert client.post("/api/users", json={"username": "grandma", "password": "Tea-Garden-2026", "role": "viewer"},
                       headers=h).status_code == 200
    client.cookies.clear()
    hv = login(client, "grandma", "Tea-Garden-2026")
    assert client.get("/api/overview").status_code == 200
    assert client.post("/api/emergency", json={"enabled": True}, headers=hv).status_code == 403
    assert client.get("/api/dns/log").status_code == 403
    assert client.get("/api/backup").status_code == 403
    client.cookies.clear()


def test_schedule_crud_and_validation(client):
    h = login(client, pw="Palm-Lantern-77")
    bad = client.post("/api/schedules", json={"name": "x", "windows": [{"days": [9], "start": "21:00", "end": "07:00"}]}, headers=h)
    assert bad.status_code == 422
    ok = client.post("/api/schedules", json={"name": "Late", "windows": [{"days": [0, 1], "start": "22:00", "end": "06:00"}]},
                     headers=h)
    assert ok.status_code == 200
    s = next(x for x in client.get("/api/schedules").json() if x["name"] == "Late")
    assert s["next_change"] and "next day" in s["summary"]
    assert client.delete(f"/api/schedules/{s['id']}", headers=h).status_code == 200


def test_backup_restore_roundtrip(client):
    h = login(client, pw="Palm-Lantern-77")
    data = client.get("/api/backup").json()
    n = len(data["tables"]["devices"])
    assert data["format"] == "family-firewall-backup" and n > 5
    assert all("totp_secret" not in u for u in data["tables"]["users"])
    client.post("/api/people", json={"name": "Temporary"}, headers=h)
    r = client.post("/api/restore", content=__import__("json").dumps(data), headers={**h, "Content-Type": "application/json"})
    assert r.status_code == 200, r.text
    assert not any(p["name"] == "Temporary" for p in client.get("/api/people").json())
    assert len(client.get("/api/devices").json()) == n
    assert client.post("/api/restore", content=b'{"format":"other"}', headers=h).status_code == 422


def test_reports_and_exports(client):
    login(client, pw="Palm-Lantern-77")
    r = client.get("/api/reports/summary?period=week&format=csv")
    assert r.status_code == 200 and r.text.startswith("device,person")
    j = client.get("/api/reports/summary?period=day").json()
    total = j["usage"]["total"]["down"]
    assert total == sum(d["down"] for d in j["usage"]["devices"])   # KPI totals reconcile with per-device rows


def test_logout_invalidates_session(client):
    h = login(client, pw="Palm-Lantern-77")
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/overview").status_code == 401


def test_direct_to_router_for_iptv(client):
    h = login(client, pw="Palm-Lantern-77")
    tv = next(d for d in client.get("/api/devices").json() if d["name"] == "Living room TV")
    r = client.patch(f"/api/devices/{tv['id']}", json={"direct": True}, headers=h)
    assert r.status_code == 200 and "renews" in r.json()["note"]
    rt = main.STATE["rt"]
    rt.reconcile(force=True)
    assert "directly" in rt.effective[tv["id"]]["reason"]
    client.patch(f"/api/devices/{tv['id']}", json={"direct": False}, headers=h)
