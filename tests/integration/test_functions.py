"""Functional audit: drive every API route of the dashboard once, in demo mode, and check its effect.

Runs after test_api.py (shared app and database). The admin password is reset to a known value first."""
import json
import os
import tempfile

import pytest

_tmp = tempfile.mkdtemp()
for k, v in dict(FF_DEMO="1", FF_DB=f"{_tmp}/ff.db", FF_CONFIG="/nonexistent", FF_BACKUP_DIR=f"{_tmp}/b").items():
    os.environ.setdefault(k, v)

from fastapi.testclient import TestClient  # noqa: E402

from backend.app import auth, main  # noqa: E402

PW = "Audit-Check-2026!"


@pytest.fixture(scope="module")
def c():
    with TestClient(main.app) as client:
        main.STATE["db"].x("UPDATE users SET pw_hash=?, must_change_pw=0, totp_enabled=0, totp_secret=NULL "
                           "WHERE username='admin'", (auth.hash_password(PW),))
        main.STATE["limiter"].reset("testclient")
        client.cookies.clear()
        r = client.post("/api/auth/login", json={"username": "admin", "password": PW})
        assert r.status_code == 200, r.text
        client.headers["X-CSRF-Token"] = client.get("/api/auth/me").json()["csrf"]
        yield client


def ok(r, code=200):
    assert r.status_code == code, f"{r.request.method} {r.request.url.path}: {r.status_code} {r.text[:300]}"
    return r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text


def audit_actions(c):
    return [a["action"] for a in ok(c.get("/api/audit"))["entries"]]


def test_read_only_views(c):
    for path in ("/api/overview", "/api/devices", "/api/people", "/api/groups", "/api/schedules", "/api/holidays",
                 "/api/policies", "/api/overrides", "/api/apps", "/api/services", "/api/categories",
                 "/api/domain-rules", "/api/traffic/live", "/api/traffic/kpis",
                 "/api/traffic/series?range=24h", "/api/traffic/devices?period=today", "/api/traffic/heatmap",
                 "/api/dns/summary", "/api/dns/log", "/api/events", "/api/audit", "/api/settings", "/api/users",
                 "/api/system/health", "/api/reports/summary?period=day", "/api/kiosk", "/api/openapi.json"):
        ok(c.get(path))
    assert "swagger" in ok(c.get("/api/docs")).lower()
    csv_text = ok(c.get("/api/export/devices.csv"))
    assert csv_text.startswith("name,type,person")


def test_people_and_groups_crud(c):
    pid = ok(c.post("/api/people", json={"name": "Audit Kid", "color": "#4CC9A6"}))["id"]
    ok(c.put(f"/api/people/{pid}", json={"name": "Audit Kid 2", "color": "#4CC9A6"}))
    assert any(p["name"] == "Audit Kid 2" for p in ok(c.get("/api/people")))
    gid = ok(c.post("/api/groups", json={"name": "Audit group"}))["id"]
    ok(c.put(f"/api/groups/{gid}", json={"name": "Audit group 2", "description": "x"}))
    assert any(g["name"] == "Audit group 2" for g in ok(c.get("/api/groups")))
    ok(c.delete(f"/api/groups/{gid}"))
    ok(c.delete(f"/api/people/{pid}"))
    assert not any(p["name"] == "Audit Kid 2" for p in ok(c.get("/api/people")))


def test_device_lifecycle(c):
    did = ok(c.post("/api/devices", json={"name": "Audit tablet", "mac": "02-AA-BB-CC-DD-01", "type": "tablet"}))["id"]
    d = ok(c.get(f"/api/devices/{did}"))
    assert d["mac"] == "02:aa:bb:cc:dd:01"
    ok(c.patch(f"/api/devices/{did}", json={"name": "Audit tablet 2", "approved": True}))
    assert ok(c.get(f"/api/devices/{did}"))["name"] == "Audit tablet 2"
    ok(c.post(f"/api/devices/{did}/reserve", json={"ip": "192.168.1.77"}))
    assert ok(c.get(f"/api/devices/{did}"))["reserved_ip"] == "192.168.1.77"
    assert c.post(f"/api/devices/{did}/reserve", json={"ip": "192.168.1.53"}).status_code == 422   # the Pi
    assert c.post(f"/api/devices/{did}/reserve", json={"ip": "10.0.0.5"}).status_code == 422       # outside the LAN
    ok(c.post(f"/api/devices/{did}/reserve", json={"ip": None}))
    ok(c.get(f"/api/policies/preview/{did}"))
    main.STATE["rt"].reconcile(force=True)
    v = ok(c.post(f"/api/devices/{did}/verify"))
    assert "checks" in v
    # duplicate record (private MAC) merged into the first one
    dup = ok(c.post("/api/devices", json={"name": "Audit tablet dup", "mac": "02:aa:bb:cc:dd:02"}))["id"]
    ok(c.post(f"/api/devices/{dup}/merge", json={"into": did}))
    assert c.get(f"/api/devices/{dup}").status_code == 404
    assert ok(c.get(f"/api/devices/{did}"))["mac"] == "02:aa:bb:cc:dd:02"
    ok(c.delete(f"/api/devices/{did}"))
    assert c.get(f"/api/devices/{did}").status_code == 404
    assert {"device.merge", "device.reserve", "device.update"} <= set(audit_actions(c))


def test_schedule_policy_override_and_lockdown(c):
    kid = next(d for d in ok(c.get("/api/devices")) if not d["protected"])
    sid = ok(c.post("/api/schedules", json={"name": "Audit bedtime", "windows": [
        {"days": [0, 1, 2, 3, 4, 5, 6], "start": "00:00", "end": "00:00"}]}))["id"]
    ok(c.put(f"/api/schedules/{sid}", json={"name": "Audit always", "windows": [
        {"days": [0, 1, 2, 3, 4, 5, 6], "start": "00:00", "end": "00:00"}]}))
    pid = ok(c.post("/api/policies", json={"name": "Audit block", "target_type": "device", "target_id": kid["id"],
                                           "action": "block_internet", "schedule_id": sid, "priority": 5}))["id"]
    main.STATE["rt"].reconcile(force=True)
    assert main.STATE["rt"].effective[kid["id"]]["internet"] == "blocked"
    ok(c.put(f"/api/policies/{pid}", json={"name": "Audit block", "target_type": "device", "target_id": kid["id"],
                                           "action": "block_internet", "schedule_id": sid, "enabled": False}))
    main.STATE["rt"].reconcile(force=True)
    # an allow exception then a pause on the same device: the newest override wins
    oid = ok(c.post("/api/overrides", json={"target_type": "device", "target_id": kid["id"], "kind": "pause",
                                            "minutes": 15, "reason": "audit"}))["id"]
    assert main.STATE["rt"].effective[kid["id"]]["internet"] == "blocked"
    ok(c.delete(f"/api/overrides/{oid}"))
    assert main.STATE["rt"].effective[kid["id"]]["internet"] != "blocked" or \
        main.STATE["rt"].effective[kid["id"]]["reason"] != "Paused"
    ok(c.post("/api/emergency", json={"enabled": True}))
    main.STATE["rt"].reconcile(force=True)
    assert main.STATE["rt"].effective[kid["id"]]["internet"] == "blocked"
    ok(c.post("/api/emergency", json={"enabled": False}))
    ok(c.delete(f"/api/policies/{pid}"))
    ok(c.delete(f"/api/schedules/{sid}"))
    hid = ok(c.post("/api/holidays", json={"date": "2027-12-02", "note": "National Day"}))["id"]
    ok(c.delete(f"/api/holidays/{hid}"))
    assert {"holiday.delete", "override.pause"} <= set(audit_actions(c))


def test_apps_categories_and_domains(c):
    aid = ok(c.post("/api/apps", json={"name": "Audit game", "domains": ["auditgame.example"], "confidence": "medium"}))["id"]
    ok(c.put(f"/api/apps/{aid}", json={"name": "Audit game", "domains": ["auditgame.example", "cdn.auditgame.example"]}))
    assert any(a["name"] == "Audit game" for a in ok(c.get("/api/apps")))
    cid = ok(c.post("/api/custom-categories", json={"name": "Audit cat", "domains": ["poki.com", "crazygames.com"]}))["id"]
    ok(c.delete(f"/api/custom-categories/{cid}"))
    rid = ok(c.post("/api/domain-rules", json={"kind": "deny", "domain": "https://Bad.Example.com/x",
                                               "target_type": "all"}))["id"]
    assert any(r["domain"] == "bad.example.com" for r in ok(c.get("/api/domain-rules")))
    main.STATE["rt"].reconcile(force=True)
    assert "||bad.example.com^" in main.STATE["rt"].adguard.rules
    ok(c.delete(f"/api/domain-rules/{rid}"))
    assert {"category.delete", "domain.deny.delete"} <= set(audit_actions(c))


def test_events_settings_users_backup_system(c):
    ev = ok(c.get("/api/events"))["events"]
    if ev:
        ok(c.post(f"/api/events/{ev[0]['id']}/ack"))
    s = ok(c.get("/api/settings"))
    ok(c.put("/api/settings", json={"unknown_device_policy": "block", "kiosk_show_names": True}))
    assert ok(c.get("/api/settings"))["unknown_device_policy"] == "block"
    ok(c.put("/api/settings", json={"unknown_device_policy": s.get("unknown_device_policy", "allow"),
                                     "kiosk_show_names": bool(s.get("kiosk_show_names"))}))
    uid = ok(c.post("/api/users", json={"username": "audit.viewer", "password": "Viewer-Pass-2026", "role": "viewer"}))["id"]
    assert c.post("/api/users", json={"username": "audit.viewer", "password": "Viewer-Pass-2026"}).status_code == 409
    ok(c.delete(f"/api/users/{uid}"))
    me = ok(c.get("/api/auth/me"))
    own = next(u for u in ok(c.get("/api/users")) if u["username"] == me["username"])
    assert c.delete(f"/api/users/{own['id']}").status_code == 400          # cannot delete yourself
    b = ok(c.post("/api/backup/now"))
    assert b["file"].endswith(".json")
    ok(c.post("/api/system/reapply"))
    r = c.post("/api/system/rollback")
    assert r.status_code in (200, 503)
    assert {"user.delete", "backup.save"} <= set(audit_actions(c))
    entries = ok(c.get("/api/audit"))["entries"]
    assert any(a["action"] == "user.delete" and a["target"] == "audit.viewer" for a in entries)


def test_two_step_sign_in(c):
    secret = ok(c.post("/api/auth/totp/setup"))["secret"]
    assert c.post("/api/auth/totp/enable", json={"code": "000000"}).status_code == 400
    ok(c.post("/api/auth/totp/enable", json={"code": auth.totp_now(secret)}))
    assert ok(c.get("/api/auth/me"))["totp_enabled"] is True
    ok(c.post("/api/auth/totp/disable", json={"code": auth.totp_now(secret)}))
    assert ok(c.get("/api/auth/me"))["totp_enabled"] is False


def test_csv_export_neutralises_formulas(c):
    did = ok(c.post("/api/devices", json={"name": "=HYPERLINK(\"http://x\")", "mac": "02:aa:bb:cc:dd:09"}))["id"]
    text = ok(c.get("/api/export/devices.csv"))
    assert "'=HYPERLINK" in text and "\n=HYPERLINK" not in text
    ok(c.delete(f"/api/devices/{did}"))


def test_restore_from_backup_file(c):
    data = ok(c.get("/api/backup"))
    r = c.post("/api/restore", content=json.dumps(data), headers={"Content-Type": "application/json"})
    assert r.status_code == 200, r.text


def test_event_ack_forced(c):
    main.STATE["db"].event("warning", "system", "Audit test event")
    eid = ok(c.get("/api/events"))["events"][0]["id"]
    ok(c.post(f"/api/events/{eid}/ack"))


def test_logout(c):
    ok(c.post("/api/auth/logout"))
    assert c.get("/api/devices").status_code == 401
