"""Family Firewall web application (unprivileged).

Serves the admin dashboard, the kiosk page and a JSON API. It never touches
nftables directly: every enforcement change goes through ff-policyd.

Run:  uvicorn backend.app.main:app --host 127.0.0.1 --port 8080
Demo: FF_DEMO=1 FF_DB=/tmp/ff-demo.db python -m backend.app.main
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
import uuid
from contextlib import asynccontextmanager
from typing import Literal, Optional
from zoneinfo import ZoneInfo

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import auth, backup, config, inventory, policy
from . import schedule as sch
from .db import DB
from .integrations import AdGuardError, PolicydError
from .runtime import Runtime

log = logging.getLogger("ff.web")
CFG = config.load()
DEFAULT_ADMIN = ("admin", "Firewall")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
DEVICE_TYPES = ("phone", "tablet", "laptop", "desktop", "tv", "console", "iot", "unknown")

STATE: dict = {}


# ============================================================ startup
def make_runtime(db: DB) -> Runtime:
    if CFG.demo:
        from . import demo
        demo.seed(db, CFG.tz)
        rt = demo.DemoRuntime(CFG, db, adguard=demo.FakeAdGuard(), sys_snapshot=demo.fake_snapshot)
        rt.policyd = demo.FakePolicyd(rt)
        return rt
    return Runtime(CFG, db)


def seed_defaults(db: DB):
    if not db.one("SELECT 1 FROM users"):
        db.x("INSERT INTO users(username,pw_hash,role,must_change_pw,created_at) VALUES(?,?,?,?,?)",
             (DEFAULT_ADMIN[0], auth.hash_password(DEFAULT_ADMIN[1]), "admin", 1, time.time()))
        db.event("warning", "security", "Default admin account created. Change the password from Settings.")
    cat = json.loads(CFG.app_catalog.read_text())["profiles"]
    for p in cat:
        db.x("""INSERT INTO app_profiles(id,name,category,description,adguard_services,domains,ports,confidence,false_positive,source,builtin,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,1,?) ON CONFLICT(id) DO NOTHING""",
             (p["id"], p["name"], p["category"], p.get("description", ""), json.dumps(p["adguard_services"]),
              json.dumps(p["domains"]), json.dumps(p["ports"]), p["confidence"], p.get("false_positive", ""),
              p.get("source", ""), time.time()))
    defaults = {"unknown_device_policy": "allow", "malware_protection": True, "emergency_lockdown": False,
                "kiosk_show_names": False, "traffic_alert_gb_day": 0,
                "emergency_allowlist": ["moe.gov.ae", "apple.com", "icloud.com", "microsoft.com", "gstatic.com"]}
    for k, v in defaults.items():
        if db.get_setting(k) is None:
            db.set_setting(k, v)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    db = DB(CFG.db_path, CFG.migrations_dir)
    seed_defaults(db)
    rt = make_runtime(db)
    STATE.update(db=db, rt=rt, limiter=auth.LoginLimiter())
    threading.Thread(target=rt.start, daemon=True, name="ff-start").start()
    threading.Thread(target=_nightly_backup, daemon=True, name="ff-backup").start()
    yield
    rt.shutdown()


def _nightly_backup():
    rt: Runtime = STATE["rt"]
    while not rt.stop.wait(3600):
        if dt.datetime.now(ZoneInfo(CFG.tz)).hour == 3 and not CFG.demo:
            try:
                p = backup.write_file(STATE["db"], CFG.backup_dir, "nightly")
                STATE["db"].event("info", "system", f"Nightly backup saved ({p.stat().st_size // 1024} KB)")
            except Exception as exc:
                STATE["db"].event("warning", "system", f"Nightly backup failed: {exc}")


app = FastAPI(title="Pi 5 Family Firewall API", version="1.0.0", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)  # served below, sign-in required


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not request.url.path.startswith("/api/docs"):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ============================================================ auth plumbing
def db() -> DB:
    return STATE["db"]


def rt() -> Runtime:
    return STATE["rt"]


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    xff = request.headers.get("x-forwarded-for")
    if peer in ("127.0.0.1", "::1") and xff:
        return xff.split(",")[0].strip()
    return peer


def is_local_kiosk(request: Request) -> bool:
    peer = request.client.host if request.client else ""
    return peer in ("127.0.0.1", "::1") and "x-forwarded-for" not in request.headers


def is_https(request: Request) -> bool:
    return request.headers.get("x-forwarded-proto", request.url.scheme) == "https"


def current_session(request: Request) -> Optional[dict]:
    tok = request.cookies.get(auth.COOKIE)
    if not tok:
        return None
    s = db().one("""SELECT s.*, u.username, u.role, u.must_change_pw, u.totp_enabled FROM sessions s
                    JOIN users u ON u.id=s.user_id WHERE s.token_hash=?""", (auth.token_hash(tok),))
    now = time.time()
    if not s or s["expires_at"] < now or s["last_seen"] < now - auth.SESSION_IDLE:
        return None
    if now - s["last_seen"] > 30:
        db().x("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, s["token_hash"]))
    return s


PW_CHANGE_ALLOWED = {"/api/auth/password", "/api/auth/logout", "/api/auth/totp/setup", "/api/auth/totp/enable"}


def require_user(request: Request) -> dict:
    s = current_session(request)
    if not s:
        raise HTTPException(401, "Sign in to continue.")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("x-csrf-token", "")
        if not sent or not secrets.compare_digest(sent, s["csrf"]):
            raise HTTPException(403, "Security token missing or expired. Reload the page.")
        # The default password is printed in the README: until it is changed, the account can only change it.
        if s["must_change_pw"] and request.url.path not in PW_CHANGE_ALLOWED \
                and not (request.url.path.startswith("/api/devices/") and request.url.path.endswith("/verify")):
            raise HTTPException(403, "Change the default password first (Settings > Your password).")
    s["ip"] = client_ip(request)
    return s


def require_admin(user: dict = Depends(require_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "Only administrators can change settings.")
    return user


def kick_reconcile():
    threading.Thread(target=lambda: _safe(rt().reconcile), daemon=True).start()
    threading.Thread(target=lambda: _safe(rt().compute_next_changes), daemon=True).start()


def _safe(fn):
    try:
        fn()
    except Exception:
        log.exception("background task failed")


# ============================================================ models
TargetType = Literal["device", "group", "all"]


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    totp: Optional[str] = Field(default=None, max_length=8)


class PasswordIn(BaseModel):
    current: str = Field(max_length=256)
    new: str = Field(min_length=1, max_length=256)


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class UserIn(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,32}$")
    password: str = Field(max_length=256)
    role: Literal["admin", "viewer"] = "viewer"


class DeviceIn(BaseModel):
    name: Optional[str] = Field(default=None, max_length=60)
    type: Optional[Literal[DEVICE_TYPES]] = None  # type: ignore[valid-type]
    person_id: Optional[int] = None
    group_id: Optional[int] = None
    notes: Optional[str] = Field(default=None, max_length=500)
    approved: Optional[bool] = None
    protected: Optional[bool] = None
    disabled: Optional[bool] = None
    log_dns: Optional[bool] = None
    direct: Optional[bool] = None
    clear_person: bool = False
    clear_group: bool = False


class DeviceNew(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    mac: str
    type: Literal[DEVICE_TYPES] = "unknown"  # type: ignore[valid-type]

    @field_validator("mac")
    @classmethod
    def _mac(cls, v):
        v = v.strip().lower().replace("-", ":")
        if not MAC_RE.match(v):
            raise ValueError("MAC must look like aa:bb:cc:dd:ee:ff")
        return v


class ReserveIn(BaseModel):
    ip: Optional[str] = None


class MergeIn(BaseModel):
    into: str


class PersonIn(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    color: str = Field(default="#7AA7FF", pattern=r"^#[0-9A-Fa-f]{6}$")
    notes: str = Field(default="", max_length=300)


class GroupIn(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    description: str = Field(default="", max_length=200)


class Window(BaseModel):
    days: list[int]
    start: str
    end: str


class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    windows: list[Window]
    start_date: Optional[str] = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    end_date: Optional[str] = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    skip_holidays: bool = False


class HolidayIn(BaseModel):
    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    note: str = Field(default="", max_length=80)


class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    enabled: bool = True
    target_type: TargetType
    target_id: Optional[str] = None
    action: Literal["block_internet", "allow_internet", "block_apps", "allow_apps", "block_categories",
                    "allow_categories", "safe_search"]
    apps: list[str] = []
    categories: list[str] = []
    schedule_id: Optional[int] = None
    priority: int = Field(default=0, ge=-100, le=100)
    expires_at: Optional[float] = None
    reason: str = Field(default="", max_length=200)


class OverrideIn(BaseModel):
    target_type: TargetType
    target_id: Optional[str] = None
    kind: Literal["pause", "allow"]
    minutes: Optional[int] = Field(default=None, ge=1, le=7 * 24 * 60)
    until: Optional[float] = None
    reason: str = Field(default="", max_length=120)


class EmergencyIn(BaseModel):
    enabled: bool


class DomainRuleIn(BaseModel):
    kind: Literal["allow", "deny"]
    domain: str
    target_type: TargetType
    target_id: Optional[str] = None
    note: str = Field(default="", max_length=120)

    @field_validator("domain")
    @classmethod
    def _dom(cls, v):
        v = v.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
        if not DOMAIN_RE.match(v):
            raise ValueError("Enter a domain like example.com")
        return v


class CustomCategoryIn(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    domains: list[str]


class AppProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    category: str = Field(default="custom", max_length=30)
    adguard_services: list[str] = []
    domains: list[str] = []
    ports: list[dict] = []
    confidence: Literal["high", "medium", "low"] = "low"
    false_positive: str = Field(default="", max_length=300)


class SettingsIn(BaseModel):
    unknown_device_policy: Optional[Literal["allow", "block"]] = None
    malware_protection: Optional[bool] = None
    kiosk_show_names: Optional[bool] = None
    traffic_alert_gb_day: Optional[float] = Field(default=None, ge=0, le=10000)
    emergency_allowlist: Optional[list[str]] = None
    retention: Optional[dict] = None


# ============================================================ helpers
def check_target(tt: str, tid: Optional[str]) -> Optional[str]:
    if tt == "all":
        return None
    if not tid:
        raise HTTPException(422, "Choose a device or group.")
    if tt == "device" and not db().one("SELECT 1 FROM devices WHERE id=?", (tid,)):
        raise HTTPException(404, "Device not found.")
    if tt == "group" and not db().one("SELECT 1 FROM groups WHERE id=?", (tid,)):
        raise HTTPException(404, "Group not found.")
    return str(tid)


def target_label(tt, tid) -> str:
    if tt == "all":
        return "Whole network"
    if tt == "device":
        d = db().one("SELECT name FROM devices WHERE id=?", (tid,))
        return d["name"] if d else "Unknown device"
    g = db().one("SELECT name FROM groups WHERE id=?", (tid,))
    return f"{g['name']} group" if g else "Unknown group"


def local_midnight_ts(days_ago=0) -> int:
    z = ZoneInfo(CFG.tz)
    d = dt.datetime.now(z).replace(hour=0, minute=0, second=0, microsecond=0) - dt.timedelta(days=days_ago)
    return int(d.timestamp())


def totals_since(ts: int, device_id: Optional[str] = None) -> dict:
    """Bytes since ts. Minute samples where we have them, hourly beyond."""
    cutoff_min = db().one("SELECT MIN(ts) m FROM traffic_samples")["m"] or time.time()
    args, dev_sql = [], ""
    if device_id:
        dev_sql, args = " AND device_id=?", [device_id]
    up = dn = 0
    if ts < cutoff_min:
        r = db().one(f"SELECT COALESCE(SUM(up),0) u, COALESCE(SUM(down),0) d FROM traffic_hourly WHERE ts>=? AND ts<?{dev_sql}",
                     [ts, int(cutoff_min // 3600) * 3600] + args)
        up, dn = r["u"], r["d"]
        ts = int(cutoff_min // 3600) * 3600
    r = db().one(f"SELECT COALESCE(SUM(up),0) u, COALESCE(SUM(down),0) d FROM traffic_samples WHERE ts>=?{dev_sql}", [ts] + args)
    return {"up": up + r["u"], "down": dn + r["d"]}


def device_view(d: dict, people: dict, groups: dict) -> dict:
    r = rt()
    eff = r.effective.get(d["id"])
    out = dict(d)
    out["person"] = people.get(d["person_id"])
    out["group"] = groups.get(d["group_id"])
    out["random_mac"] = bool(d.get("mac") and int(d["mac"][:2], 16) & 2)
    out["effective"] = {k: v for k, v in eff.items() if k != "enforce"} if eff else None
    out["enforce"] = eff.get("enforce") if eff else None
    out["next_change"] = r.next_change.get(d["id"])
    out["rate"] = r.rates.get(d["id"], {"up_bps": 0, "down_bps": 0})
    conf = "confirmed" if d["approved"] and d.get("reserved_ip") else ("confirmed" if d["approved"] else "unconfirmed")
    if out["random_mac"]:
        conf += ", private MAC"
    out["identity"] = conf
    return out


def lookups():
    people = {p["id"]: p for p in db().q("SELECT * FROM people")}
    groups = {g["id"]: g for g in db().q("SELECT * FROM groups")}
    return people, groups


# ============================================================ pages
FRONT = CFG.frontend_dir


@app.get("/", include_in_schema=False)
def page_index(request: Request):
    if not current_session(request):
        return RedirectResponse("/login", status_code=303)
    return FileResponse(FRONT / "index.html")


@app.get("/login", include_in_schema=False)
def page_login():
    return FileResponse(FRONT / "login.html")


@app.get("/kiosk", include_in_schema=False)
def page_kiosk():
    return FileResponse(FRONT / "kiosk.html")


app.mount("/static", StaticFiles(directory=str(FRONT)), name="static")


# ============================================================ auth API
@app.post("/api/auth/login", tags=["auth"])
def login(body: LoginIn, request: Request, response: Response):
    ip = client_ip(request)
    lim: auth.LoginLimiter = STATE["limiter"]
    wait = lim.blocked(ip)
    if wait:
        raise HTTPException(429, f"Too many attempts. Try again in {wait} seconds.")
    u = db().one("SELECT * FROM users WHERE username=?", (body.username,))
    ok = u and auth.verify_password(body.password, u["pw_hash"])
    if ok and u["totp_enabled"]:
        if not body.totp:
            return JSONResponse({"totp_required": True}, status_code=200)
        ok = auth.totp_verify(u["totp_secret"], body.totp)
    if not ok:
        lim.fail(ip)
        db().audit(body.username, ip, "login", result="failed")
        raise HTTPException(401, "Wrong username or password.")
    lim.reset(ip)
    tok, csrf, now = auth.new_token(), auth.new_token(), time.time()
    db().x("INSERT INTO sessions(token_hash,user_id,csrf,created_at,last_seen,expires_at,ip,user_agent) VALUES(?,?,?,?,?,?,?,?)",
           (auth.token_hash(tok), u["id"], csrf, now, now, now + auth.SESSION_ABSOLUTE, ip,
            request.headers.get("user-agent", "")[:200]))
    db().x("UPDATE users SET last_login=? WHERE id=?", (now, u["id"]))
    db().audit(u["username"], ip, "login")
    response.set_cookie(auth.COOKIE, tok, httponly=True, samesite="strict", secure=is_https(request),
                        max_age=auth.SESSION_ABSOLUTE, path="/")
    return {"ok": True, "must_change_pw": bool(u["must_change_pw"])}


@app.post("/api/auth/logout", tags=["auth"])
def logout(request: Request, response: Response, user=Depends(require_user)):
    db().x("DELETE FROM sessions WHERE token_hash=?", (user["token_hash"],))
    response.delete_cookie(auth.COOKIE, path="/")
    return {"ok": True}


@app.get("/api/auth/me", tags=["auth"])
def me(user=Depends(require_user)):
    return {"username": user["username"], "role": user["role"], "csrf": user["csrf"],
            "must_change_pw": bool(user["must_change_pw"]), "totp_enabled": bool(user["totp_enabled"]),
            "tz": CFG.tz, "mode": CFG.mode, "pi_ip": CFG.pi_ip, "demo": CFG.demo}


@app.post("/api/auth/password", tags=["auth"])
def change_password(body: PasswordIn, user=Depends(require_user)):
    u = db().one("SELECT * FROM users WHERE id=?", (user["user_id"],))
    if not auth.verify_password(body.current, u["pw_hash"]):
        raise HTTPException(400, "Current password is wrong.")
    probs = auth.password_problems(body.new, u["username"])
    if probs:
        raise HTTPException(422, " ".join(probs))
    db().x("UPDATE users SET pw_hash=?, must_change_pw=0 WHERE id=?", (auth.hash_password(body.new), u["id"]))
    db().x("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (u["id"], user["token_hash"]))
    db().audit(u["username"], user["ip"], "password.change")
    return {"ok": True}


@app.post("/api/auth/totp/setup", tags=["auth"])
def totp_setup(user=Depends(require_user)):
    secret = auth.totp_new_secret()
    db().x("UPDATE users SET totp_secret=?, totp_enabled=0 WHERE id=?", (secret, user["user_id"]))
    return {"secret": secret, "uri": auth.totp_uri(secret, user["username"])}


@app.post("/api/auth/totp/enable", tags=["auth"])
def totp_enable(body: CodeIn, user=Depends(require_user)):
    u = db().one("SELECT totp_secret FROM users WHERE id=?", (user["user_id"],))
    if not u["totp_secret"] or not auth.totp_verify(u["totp_secret"], body.code):
        raise HTTPException(400, "That code did not match. Check the time on your phone and try again.")
    db().x("UPDATE users SET totp_enabled=1 WHERE id=?", (user["user_id"],))
    db().audit(user["username"], user["ip"], "totp.enable")
    return {"ok": True}


@app.post("/api/auth/totp/disable", tags=["auth"])
def totp_disable(body: CodeIn, user=Depends(require_user)):
    u = db().one("SELECT totp_secret FROM users WHERE id=?", (user["user_id"],))
    if not u["totp_secret"] or not auth.totp_verify(u["totp_secret"], body.code):
        raise HTTPException(400, "That code did not match.")
    db().x("UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?", (user["user_id"],))
    db().audit(user["username"], user["ip"], "totp.disable")
    return {"ok": True}


@app.get("/api/users", tags=["auth"])
def list_users(user=Depends(require_admin)):
    return db().q("SELECT id,username,role,totp_enabled,created_at,last_login FROM users ORDER BY username")


@app.post("/api/users", tags=["auth"])
def add_user(body: UserIn, user=Depends(require_admin)):
    probs = auth.password_problems(body.password, body.username)
    if probs:
        raise HTTPException(422, " ".join(probs))
    if db().one("SELECT 1 FROM users WHERE username=?", (body.username,)):
        raise HTTPException(409, "That username is taken.")
    uid = db().x("INSERT INTO users(username,pw_hash,role,created_at) VALUES(?,?,?,?)",
                 (body.username, auth.hash_password(body.password), body.role, time.time()))
    db().audit(user["username"], user["ip"], "user.create", body.username, new={"role": body.role})
    return {"id": uid}


@app.delete("/api/users/{uid}", tags=["auth"])
def del_user(uid: int, user=Depends(require_admin)):
    if uid == user["user_id"]:
        raise HTTPException(400, "You cannot delete your own account.")
    if db().one("SELECT COUNT(*) n FROM users WHERE role='admin' AND id<>?", (uid,))["n"] == 0:
        raise HTTPException(400, "Keep at least one administrator.")
    gone = db().one("SELECT username, role FROM users WHERE id=?", (uid,))
    db().x("DELETE FROM users WHERE id=?", (uid,))
    db().audit(user["username"], user["ip"], "user.delete", gone["username"] if gone else str(uid), old=gone)
    return {"ok": True}


# ============================================================ overview
@app.get("/api/overview", tags=["overview"])
def overview(user=Depends(require_user)):
    r = rt()
    people, groups = lookups()
    devices = [device_view(d, people, groups) for d in db().q("SELECT * FROM devices WHERE disabled=0")]
    now = time.time()
    live = list(r.live)[-1] if r.live else (now, 0, 0)
    today = totals_since(local_midnight_ts())
    paused = [d for d in devices if d["effective"] and d["effective"]["internet"] == "blocked"]
    dns = {}
    try:
        st = r.adguard.stats()
        dns = {"queries": st.get("num_dns_queries", 0), "blocked": st.get("num_blocked_filtering", 0)
               + st.get("num_replaced_parental", 0) + st.get("num_replaced_safebrowsing", 0),
               "avg_ms": round(1000 * st.get("avg_processing_time", 0), 1)}
    except AdGuardError:
        dns = {"error": "DNS filter not reachable"}
    ctx = policy.load_ctx(db(), CFG.tz)
    nowdt = dt.datetime.now(dt.timezone.utc)
    active_pols = [p for p in ctx.policies if policy.policy_active(p, nowdt, ctx)]
    active_ovs = [o for o in ctx.overrides if policy.override_active(o, nowdt)]
    upcoming = sorted([{"device_id": d["id"], "device": d["name"], **d["next_change"]}
                       for d in devices if d["next_change"]], key=lambda x: x["at"])[:6]
    household = []
    for pid, p in people.items():
        household.append({"person": p, "devices": [d for d in devices if d["person_id"] == pid]})
    unassigned = [d for d in devices if not d["person_id"]]
    alerts = db().q("SELECT * FROM events WHERE level<>'info' ORDER BY ts DESC LIMIT 6")
    return {
        "wan": r.health.get("wan", {}), "system": r.health.get("system", {}),
        "scheduler": r.health.get("scheduler", {}), "firewall": r.health.get("policyd", {}),
        "dns_health": r.health.get("dns", {}), "ipv6": r.health.get("ipv6", {}),
        "now": {"up_bps": live[1], "down_bps": live[2]},
        "today": today, "dns": dns,
        "devices": {"total": len(devices), "online": sum(1 for d in devices if d["online"]), "paused": len(paused),
                    "new": sum(1 for d in devices if not d["approved"])},
        "restrictions": {"policies": len(active_pols), "overrides": len(active_ovs)},
        "emergency": ctx.emergency, "upcoming": upcoming, "household": household, "unassigned": unassigned,
        "alerts": alerts, "default_password": bool(user["must_change_pw"]),
    }


# ============================================================ devices
@app.get("/api/devices", tags=["devices"])
def list_devices(user=Depends(require_user)):
    people, groups = lookups()
    return [device_view(d, people, groups) for d in db().q("SELECT * FROM devices ORDER BY online DESC, name")]


@app.get("/api/devices/{did}", tags=["devices"])
def get_device(did: str, user=Depends(require_user)):
    d = db().one("SELECT * FROM devices WHERE id=?", (did,))
    if not d:
        raise HTTPException(404, "Device not found.")
    people, groups = lookups()
    out = device_view(d, people, groups)
    out["identifiers"] = db().q("SELECT kind,value,first_seen,last_seen FROM device_identifiers WHERE device_id=? ORDER BY last_seen DESC LIMIT 20", (did,))
    out["events"] = db().q("SELECT * FROM events WHERE device_id=? ORDER BY ts DESC LIMIT 20", (did,))
    out["policies"] = db().q("""SELECT * FROM policies WHERE (target_type='device' AND target_id=?)
                                 OR (target_type='group' AND target_id=?) OR target_type='all' ORDER BY priority DESC""",
                             (did, str(d["group_id"])))
    for p in out["policies"]:
        p["params"] = json.loads(p["params"])
    out["overrides"] = db().q("SELECT * FROM overrides WHERE cancelled=0 AND ends_at>? AND target_type='device' AND target_id=?",
                              (time.time(), did))
    out["today"] = totals_since(local_midnight_ts(), did)
    out["week"] = totals_since(local_midnight_ts(6), did)
    return out


@app.post("/api/devices", tags=["devices"])
def add_device(body: DeviceNew, user=Depends(require_admin)):
    if db().one("SELECT 1 FROM devices WHERE mac=?", (body.mac,)):
        raise HTTPException(409, "A device with this MAC address already exists.")
    did = str(uuid.uuid4())
    db().x("INSERT INTO devices(id,name,mac,type,first_seen,approved) VALUES(?,?,?,?,?,1)",
           (did, body.name, body.mac, body.type, time.time()))
    db().audit(user["username"], user["ip"], "device.create", body.name, new=body.model_dump())
    return {"id": did}


@app.patch("/api/devices/{did}", tags=["devices"])
def update_device(did: str, body: DeviceIn, user=Depends(require_admin)):
    d = db().one("SELECT * FROM devices WHERE id=?", (did,))
    if not d:
        raise HTTPException(404, "Device not found.")
    ch = body.model_dump(exclude_none=True, exclude={"clear_person", "clear_group"})
    if body.clear_person:
        ch["person_id"] = None
    if body.clear_group:
        ch["group_id"] = None
    if ch.get("person_id") and not db().one("SELECT 1 FROM people WHERE id=?", (ch["person_id"],)):
        raise HTTPException(404, "Person not found.")
    if ch.get("group_id") and not db().one("SELECT 1 FROM groups WHERE id=?", (ch["group_id"],)):
        raise HTTPException(404, "Group not found.")
    if ch.get("protected") is False and d["protected"]:
        if db().one("SELECT COUNT(*) n FROM devices WHERE protected=1 AND id<>?", (did,))["n"] == 0 and CFG.mgmt_access == "admins":
            raise HTTPException(400, "This is the last protected admin device. Protect another device first so you keep access.")
    if ch.get("direct") and CFG.mode != "single":
        raise HTTPException(400, "Direct-to-router is only possible in single-port mode.")
    if ch.get("direct") and not d["mac"]:
        raise HTTPException(400, "This device has no MAC address, so DHCP cannot recognise it.")
    if not ch:
        return {"ok": True}
    for k in ("approved", "protected", "disabled", "log_dns", "direct"):
        if k in ch:
            ch[k] = int(ch[k])
    sets = ", ".join(f"{k}=?" for k in ch)
    db().x(f"UPDATE devices SET {sets} WHERE id=?", list(ch.values()) + [did])
    db().audit(user["username"], user["ip"], "device.update", d["name"], old={k: d[k] for k in ch}, new=ch)
    kick_reconcile()
    if "direct" in ch and bool(ch["direct"]) != bool(d.get("direct")):
        return {"ok": True, "note": "Takes effect when the device renews its DHCP lease. Restart it to apply now."}
    return {"ok": True}


@app.delete("/api/devices/{did}", tags=["devices"])
def delete_device(did: str, user=Depends(require_admin)):
    d = db().one("SELECT * FROM devices WHERE id=?", (did,))
    if not d:
        raise HTTPException(404, "Device not found.")
    db().x("DELETE FROM devices WHERE id=?", (did,))
    db().x("DELETE FROM policies WHERE target_type='device' AND target_id=?", (did,))
    db().audit(user["username"], user["ip"], "device.delete", d["name"], old=d)
    kick_reconcile()
    return {"ok": True}


@app.post("/api/devices/{did}/merge", tags=["devices"])
def merge_device(did: str, body: MergeIn, user=Depends(require_admin)):
    """Merge a duplicate record (e.g. a phone that changed its private MAC) into an existing one."""
    src = db().one("SELECT * FROM devices WHERE id=?", (did,))
    dst = db().one("SELECT * FROM devices WHERE id=?", (body.into,))
    if not src or not dst or did == body.into:
        raise HTTPException(400, "Pick two different devices.")
    with db().tx() as c:
        c.execute("UPDATE devices SET mac=NULL WHERE id=?", (did,))
        c.execute("UPDATE devices SET mac=?, ip=COALESCE(?,ip), last_seen=MAX(COALESCE(last_seen,0),?) WHERE id=?",
                  (src["mac"], src["ip"], src["last_seen"] or 0, dst["id"]))
        c.execute("UPDATE OR IGNORE device_identifiers SET device_id=? WHERE device_id=?", (dst["id"], did))
        c.execute("INSERT OR IGNORE INTO device_identifiers(device_id,kind,value,first_seen,last_seen) VALUES(?,?,?,?,?)",
                  (dst["id"], "mac", dst["mac"] or "", time.time(), time.time()))
        for t in ("traffic_samples", "traffic_hourly", "traffic_daily"):
            c.execute(f"UPDATE OR IGNORE {t} SET device_id=? WHERE device_id=?", (dst["id"], did))
        c.execute("UPDATE events SET device_id=? WHERE device_id=?", (dst["id"], did))
        c.execute("DELETE FROM devices WHERE id=?", (did,))
    db().audit(user["username"], user["ip"], "device.merge", f"{src['name']} -> {dst['name']}")
    kick_reconcile()
    return {"ok": True}


@app.post("/api/devices/{did}/reserve", tags=["devices"])
def reserve(did: str, body: ReserveIn, user=Depends(require_admin)):
    d = db().one("SELECT * FROM devices WHERE id=?", (did,))
    if not d:
        raise HTTPException(404, "Device not found.")
    if body.ip is None:
        db().x("UPDATE devices SET reserved_ip=NULL WHERE id=?", (did,))
    else:
        try:
            ip = ipaddress.IPv4Address(body.ip)
        except ValueError:
            raise HTTPException(422, "Enter a valid IPv4 address.")
        if ip not in CFG.lan or str(ip) in (CFG.pi_ip, CFG.upstream_gw) or ip == CFG.lan.network_address \
                or ip == CFG.lan.broadcast_address:
            raise HTTPException(422, f"Pick a free address inside {CFG.lan_cidr}.")
        clash = db().one("SELECT name FROM devices WHERE reserved_ip=? AND id<>?", (str(ip), did))
        if clash:
            raise HTTPException(409, f"{ip} is already reserved for {clash['name']}.")
        db().x("UPDATE devices SET reserved_ip=?, approved=1 WHERE id=?", (str(ip), did))
    db().audit(user["username"], user["ip"], "device.reserve", d["name"], old=d["reserved_ip"], new=body.ip)
    kick_reconcile()
    return {"ok": True, "note": "The device picks up the reserved address when it renews its lease or reconnects to Wi-Fi."}


@app.post("/api/devices/{did}/verify", tags=["devices"])
def verify_device(did: str, user=Depends(require_user)):
    """Compare what the policy engine wants with what the kernel and DNS filter actually hold."""
    d = db().one("SELECT * FROM devices WHERE id=?", (did,))
    if not d:
        raise HTTPException(404, "Device not found.")
    eff = rt().effective.get(did)
    if not eff:
        raise HTTPException(409, "Policy not computed yet. Try again in a few seconds.")
    checks = []
    try:
        sets = rt().policyd.sets()["sets"]
        in_ip = d["ip"] in sets.get("blocked_v4", [])
        in_mac = (d["mac"] or "") in sets.get("blocked_mac", [])
        want = eff["internet"] == "blocked"
        checks.append({"check": "Firewall block list", "expected": "listed" if want else "not listed",
                       "actual": "listed" if (in_ip or in_mac) else "not listed", "ok": want == (in_ip or in_mac)})
    except (PolicydError, KeyError) as exc:
        checks.append({"check": "Firewall block list", "ok": False, "actual": f"unavailable: {exc}"})
    try:
        clients = rt().adguard.clients().get("clients") or []
        mine = [c for c in clients if d["ip"] in (c.get("ids") or [])]
        if mine:
            want = set(eff["enforce"]["services"]) if not d["protected"] else set()
            got = set(mine[0].get("blocked_services") or [])
            checks.append({"check": "DNS filter blocked services", "expected": f"{len(want)} services",
                           "actual": f"{len(got)} services", "ok": want == got})
        else:
            checks.append({"check": "DNS filter client", "ok": False, "actual": "device not registered yet"})
    except AdGuardError as exc:
        checks.append({"check": "DNS filter client", "ok": False, "actual": f"unavailable: {exc}"})
    return {"verified": all(c["ok"] for c in checks), "checks": checks, "at": time.time()}


# ============================================================ people & groups
@app.get("/api/people", tags=["people"])
def list_people(user=Depends(require_user)):
    rows = db().q("SELECT p.*, (SELECT COUNT(*) FROM devices d WHERE d.person_id=p.id) devices FROM people p ORDER BY name")
    return rows


@app.post("/api/people", tags=["people"])
def add_person(body: PersonIn, user=Depends(require_admin)):
    pid = db().x("INSERT INTO people(name,color,notes) VALUES(?,?,?)", (body.name, body.color, body.notes))
    db().audit(user["username"], user["ip"], "person.create", body.name)
    return {"id": pid}


@app.put("/api/people/{pid}", tags=["people"])
def edit_person(pid: int, body: PersonIn, user=Depends(require_admin)):
    db().x("UPDATE people SET name=?, color=?, notes=? WHERE id=?", (body.name, body.color, body.notes, pid))
    db().audit(user["username"], user["ip"], "person.update", body.name)
    return {"ok": True}


@app.delete("/api/people/{pid}", tags=["people"])
def del_person(pid: int, user=Depends(require_admin)):
    db().x("DELETE FROM people WHERE id=?", (pid,))
    db().audit(user["username"], user["ip"], "person.delete", str(pid))
    return {"ok": True}


@app.get("/api/groups", tags=["people"])
def list_groups(user=Depends(require_user)):
    return db().q("SELECT g.*, (SELECT COUNT(*) FROM devices d WHERE d.group_id=g.id) devices FROM groups g ORDER BY name")


@app.post("/api/groups", tags=["people"])
def add_group(body: GroupIn, user=Depends(require_admin)):
    if db().one("SELECT 1 FROM groups WHERE name=?", (body.name,)):
        raise HTTPException(409, "A group with that name exists.")
    gid = db().x("INSERT INTO groups(name,description) VALUES(?,?)", (body.name, body.description))
    db().audit(user["username"], user["ip"], "group.create", body.name)
    return {"id": gid}


@app.put("/api/groups/{gid}", tags=["people"])
def edit_group(gid: int, body: GroupIn, user=Depends(require_admin)):
    db().x("UPDATE groups SET name=?, description=? WHERE id=?", (body.name, body.description, gid))
    db().audit(user["username"], user["ip"], "group.update", body.name)
    return {"ok": True}


@app.delete("/api/groups/{gid}", tags=["people"])
def del_group(gid: int, user=Depends(require_admin)):
    db().x("DELETE FROM policies WHERE target_type='group' AND target_id=?", (str(gid),))
    db().x("DELETE FROM groups WHERE id=?", (gid,))
    db().audit(user["username"], user["ip"], "group.delete", str(gid))
    kick_reconcile()
    return {"ok": True}


# ============================================================ schedules
def schedule_out(s: dict, ctx) -> dict:
    out = dict(s)
    out["windows"] = json.loads(s["windows"])
    out["summary"] = sch.describe(s)
    now = dt.datetime.now(dt.timezone.utc)
    out["active_now"] = sch.schedule_active(s, now, CFG.tz, ctx.holidays)
    b = sch.boundaries(s, now, CFG.tz, 8)
    nxt = None
    for t in b:
        if sch.schedule_active(s, t + dt.timedelta(seconds=1), CFG.tz, ctx.holidays) != out["active_now"]:
            nxt = t.timestamp()
            break
    out["next_change"] = nxt
    out["used_by"] = db().q("SELECT id,name,target_type,target_id FROM policies WHERE schedule_id=?", (s["id"],))
    for u in out["used_by"]:
        u["target"] = target_label(u["target_type"], u["target_id"])
    return out


@app.get("/api/schedules", tags=["schedules"])
def list_schedules(user=Depends(require_user)):
    ctx = policy.load_ctx(db(), CFG.tz)
    return [schedule_out(s, ctx) for s in db().q("SELECT * FROM schedules ORDER BY name")]


def _sched_payload(body: ScheduleIn):
    try:
        wins = sch.validate_windows([w.model_dump() for w in body.windows])
    except (ValueError, KeyError) as exc:
        raise HTTPException(422, str(exc))
    if body.start_date and body.end_date and body.end_date < body.start_date:
        raise HTTPException(422, "End date is before start date.")
    return wins


@app.post("/api/schedules", tags=["schedules"])
def add_schedule(body: ScheduleIn, user=Depends(require_admin)):
    wins = _sched_payload(body)
    sid = db().x("INSERT INTO schedules(name,windows,start_date,end_date,skip_holidays,created_at) VALUES(?,?,?,?,?,?)",
                 (body.name, json.dumps(wins), body.start_date, body.end_date, int(body.skip_holidays), time.time()))
    db().audit(user["username"], user["ip"], "schedule.create", body.name, new=body.model_dump())
    return {"id": sid}


@app.put("/api/schedules/{sid}", tags=["schedules"])
def edit_schedule(sid: int, body: ScheduleIn, user=Depends(require_admin)):
    old = db().one("SELECT * FROM schedules WHERE id=?", (sid,))
    if not old:
        raise HTTPException(404, "Schedule not found.")
    wins = _sched_payload(body)
    db().x("UPDATE schedules SET name=?, windows=?, start_date=?, end_date=?, skip_holidays=? WHERE id=?",
           (body.name, json.dumps(wins), body.start_date, body.end_date, int(body.skip_holidays), sid))
    db().audit(user["username"], user["ip"], "schedule.update", body.name, old=old, new=body.model_dump())
    kick_reconcile()
    return {"ok": True}


@app.delete("/api/schedules/{sid}", tags=["schedules"])
def del_schedule(sid: int, user=Depends(require_admin)):
    if db().one("SELECT 1 FROM policies WHERE schedule_id=?", (sid,)):
        raise HTTPException(409, "Rules still use this schedule. Change those rules first.")
    db().x("DELETE FROM schedules WHERE id=?", (sid,))
    db().audit(user["username"], user["ip"], "schedule.delete", str(sid))
    return {"ok": True}


@app.get("/api/holidays", tags=["schedules"])
def list_holidays(user=Depends(require_user)):
    return db().q("SELECT * FROM schedule_exceptions ORDER BY date")


@app.post("/api/holidays", tags=["schedules"])
def add_holiday(body: HolidayIn, user=Depends(require_admin)):
    hid = db().x("INSERT INTO schedule_exceptions(date,note) VALUES(?,?)", (body.date, body.note))
    db().audit(user["username"], user["ip"], "holiday.create", body.date)
    kick_reconcile()
    return {"id": hid}


@app.delete("/api/holidays/{hid}", tags=["schedules"])
def del_holiday(hid: int, user=Depends(require_admin)):
    old = db().one("SELECT * FROM schedule_exceptions WHERE id=?", (hid,))
    db().x("DELETE FROM schedule_exceptions WHERE id=?", (hid,))
    db().audit(user["username"], user["ip"], "holiday.delete", (old or {}).get("date"), old=old)
    kick_reconcile()
    return {"ok": True}


# ============================================================ policies
def policy_out(p: dict, ctx) -> dict:
    out = dict(p)
    out["params"] = json.loads(p["params"]) if isinstance(p["params"], str) else p["params"]
    out["target"] = target_label(p["target_type"], p["target_id"])
    s = ctx.schedules.get(p["schedule_id"]) if p["schedule_id"] else None
    out["schedule"] = {"id": s["id"], "name": s["name"], "summary": sch.describe(s)} if s else None
    pp = dict(p, params=out["params"])
    out["active_now"] = policy.policy_active(pp, dt.datetime.now(dt.timezone.utc), ctx)
    out["method"] = method_for(p["action"], out["params"])
    return out


def method_for(action: str, params: dict) -> list[str]:
    if action in ("block_internet", "allow_internet"):
        return ["Full device internet block (firewall, IPv4 + MAC)"]
    if action == "safe_search":
        return ["DNS/domain-based (Safe Search rewrite)"]
    m = set()
    profs = {r["id"]: r for r in rt().app_profiles()}
    for a in params.get("apps", []):
        p = profs.get(a)
        if p:
            if p["adguard_services"] or p["domains"]:
                m.add("DNS/domain-based")
            if p["ports"]:
                m.add("Protocol/port-based")
    for c in params.get("categories", []):
        if c.startswith("custom:"):
            m.add("DNS/domain-based (your list)")
        elif c in policy.CATEGORIES:
            m.add(policy.CATEGORIES[c]["method"])
    return sorted(m)


@app.get("/api/policies", tags=["policies"])
def list_policies(user=Depends(require_user)):
    ctx = policy.load_ctx(db(), CFG.tz)
    return [policy_out(p, ctx) for p in db().q("SELECT * FROM policies ORDER BY target_type, priority DESC, name")]


def _policy_values(body: PolicyIn):
    tid = check_target(body.target_type, body.target_id)
    if body.schedule_id and not db().one("SELECT 1 FROM schedules WHERE id=?", (body.schedule_id,)):
        raise HTTPException(404, "Schedule not found.")
    params = {}
    if body.action in ("block_apps", "allow_apps"):
        known = {r["id"] for r in db().q("SELECT id FROM app_profiles")}
        bad = [a for a in body.apps if a not in known]
        if not body.apps or bad:
            raise HTTPException(422, "Choose at least one known app." + (f" Unknown: {', '.join(bad)}" if bad else ""))
        params["apps"] = sorted(set(body.apps))
    if body.action in ("block_categories", "allow_categories"):
        known = set(policy.CATEGORIES) | {f"custom:{r['id']}" for r in db().q("SELECT id FROM custom_categories")}
        bad = [c for c in body.categories if c not in known]
        if not body.categories or bad:
            raise HTTPException(422, "Choose at least one known category.")
        params["categories"] = sorted(set(body.categories))
    if body.action in ("block_internet",) and body.target_type == "all":
        raise HTTPException(422, "To block everyone, use Emergency lockdown on the Internet Access page.")
    return tid, params


@app.post("/api/policies", tags=["policies"])
def add_policy(body: PolicyIn, user=Depends(require_admin)):
    tid, params = _policy_values(body)
    now = time.time()
    pid = db().x("""INSERT INTO policies(name,enabled,target_type,target_id,action,params,schedule_id,priority,expires_at,reason,
                    created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 (body.name, int(body.enabled), body.target_type, tid, body.action, json.dumps(params), body.schedule_id,
                  body.priority, body.expires_at, body.reason, user["username"], now, now))
    db().audit(user["username"], user["ip"], "policy.create", body.name, new=body.model_dump())
    kick_reconcile()
    return {"id": pid}


@app.put("/api/policies/{pid}", tags=["policies"])
def edit_policy(pid: int, body: PolicyIn, user=Depends(require_admin)):
    old = db().one("SELECT * FROM policies WHERE id=?", (pid,))
    if not old:
        raise HTTPException(404, "Rule not found.")
    tid, params = _policy_values(body)
    db().x("""UPDATE policies SET name=?,enabled=?,target_type=?,target_id=?,action=?,params=?,schedule_id=?,priority=?,
              expires_at=?,reason=?,updated_at=? WHERE id=?""",
           (body.name, int(body.enabled), body.target_type, tid, body.action, json.dumps(params), body.schedule_id,
            body.priority, body.expires_at, body.reason, time.time(), pid))
    db().audit(user["username"], user["ip"], "policy.update", body.name, old=old, new=body.model_dump())
    kick_reconcile()
    return {"ok": True}


@app.delete("/api/policies/{pid}", tags=["policies"])
def del_policy(pid: int, user=Depends(require_admin)):
    old = db().one("SELECT * FROM policies WHERE id=?", (pid,))
    db().x("DELETE FROM policies WHERE id=?", (pid,))
    db().audit(user["username"], user["ip"], "policy.delete", old["name"] if old else str(pid), old=old)
    kick_reconcile()
    return {"ok": True}


@app.get("/api/policies/preview/{did}", tags=["policies"])
def preview(did: str, at: Optional[float] = None, user=Depends(require_user)):
    """Effective policy for a device now (or at a future time) and why."""
    d = db().one("SELECT * FROM devices WHERE id=?", (did,))
    if not d:
        raise HTTPException(404, "Device not found.")
    ctx = policy.load_ctx(db(), CFG.tz)
    when = dt.datetime.fromtimestamp(at, dt.timezone.utc) if at else dt.datetime.now(dt.timezone.utc)
    e = policy.evaluate(ctx, d, when)
    e["enforce"] = rt().expand(e)
    return {"at": when.timestamp(), "effective": e, "next_change": policy.next_transition(ctx, d, when)}


# ============================================================ overrides / emergency
@app.get("/api/overrides", tags=["internet"])
def list_overrides(user=Depends(require_user)):
    rows = db().q("SELECT * FROM overrides WHERE cancelled=0 AND ends_at>? ORDER BY ends_at", (time.time(),))
    for r in rows:
        r["target"] = target_label(r["target_type"], r["target_id"])
    return rows


@app.post("/api/overrides", tags=["internet"])
def add_override(body: OverrideIn, user=Depends(require_admin)):
    tid = check_target(body.target_type, body.target_id)
    if body.target_type == "all" and body.kind == "pause":
        raise HTTPException(422, "To pause everyone, use Emergency lockdown.")
    if body.target_type == "device":
        d = db().one("SELECT protected,name FROM devices WHERE id=?", (tid,))
        if d["protected"] and body.kind == "pause":
            raise HTTPException(400, f"{d['name']} is a protected admin device and cannot be paused.")
    now = time.time()
    if body.minutes:
        end = now + body.minutes * 60
    elif body.until and body.until > now:
        end = min(body.until, now + 7 * 86400)
    else:
        raise HTTPException(422, "Choose how long, or an end time in the future.")
    oid = db().x("INSERT INTO overrides(target_type,target_id,kind,starts_at,ends_at,reason,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
                 (body.target_type, tid, body.kind, now, end, body.reason, user["username"], now))
    db().audit(user["username"], user["ip"], f"override.{body.kind}", target_label(body.target_type, tid),
               new={"until": end, "reason": body.reason})
    rt().reconcile()
    _safe(rt().compute_next_changes)
    return {"id": oid, "ends_at": end}


@app.delete("/api/overrides/{oid}", tags=["internet"])
def cancel_override(oid: int, user=Depends(require_admin)):
    o = db().one("SELECT * FROM overrides WHERE id=?", (oid,))
    if not o:
        raise HTTPException(404, "Not found.")
    db().x("UPDATE overrides SET cancelled=1 WHERE id=?", (oid,))
    db().audit(user["username"], user["ip"], f"override.{o['kind']}.cancel", target_label(o["target_type"], o["target_id"]))
    rt().reconcile()
    _safe(rt().compute_next_changes)
    return {"ok": True}


@app.post("/api/emergency", tags=["internet"])
def emergency(body: EmergencyIn, user=Depends(require_admin)):
    if body.enabled and not db().one("SELECT 1 FROM devices WHERE protected=1"):
        raise HTTPException(400, "Mark at least one device as a protected admin device first, so you keep access.")
    db().set_setting("emergency_lockdown", body.enabled)
    db().event("critical" if body.enabled else "info", "policy",
               "Emergency lockdown ON: all non-admin devices are offline" if body.enabled else "Emergency lockdown OFF")
    db().audit(user["username"], user["ip"], "emergency", new=body.enabled)
    rt().reconcile()
    return {"ok": True}


# ============================================================ apps & categories
@app.get("/api/apps", tags=["filtering"])
def list_apps(user=Depends(require_user)):
    avail = {s["id"] for s in rt().services_catalog()}
    out = []
    for p in rt().app_profiles():
        p["available_services"] = [s for s in p["adguard_services"] if s in avail or not avail]
        p["missing_services"] = [s for s in p["adguard_services"] if avail and s not in avail]
        methods = []
        if p["adguard_services"] or p["domains"]:
            methods.append("DNS/domain-based")
        if p["ports"]:
            methods.append("Protocol/port-based")
        p["methods"] = methods
        out.append(p)
    return out


@app.put("/api/apps/{aid}", tags=["filtering"])
def edit_app(aid: str, body: AppProfileIn, user=Depends(require_admin)):
    _validate_app(body)
    old = db().one("SELECT * FROM app_profiles WHERE id=?", (aid,))
    if not old:
        raise HTTPException(404, "App profile not found.")
    db().x("""UPDATE app_profiles SET name=?,category=?,adguard_services=?,domains=?,ports=?,confidence=?,false_positive=?,
              updated_at=?, source=CASE WHEN builtin=1 THEN source || ' (edited)' ELSE source END WHERE id=?""",
           (body.name, body.category, json.dumps(body.adguard_services), json.dumps(body.domains), json.dumps(body.ports),
            body.confidence, body.false_positive, time.time(), aid))
    rt().profiles = {p["id"]: p for p in rt().app_profiles()}
    db().audit(user["username"], user["ip"], "app.update", body.name, old=old, new=body.model_dump())
    kick_reconcile()
    return {"ok": True}


@app.post("/api/apps", tags=["filtering"])
def add_app(body: AppProfileIn, user=Depends(require_admin)):
    _validate_app(body)
    aid = re.sub(r"[^a-z0-9]+", "_", body.name.lower()).strip("_")[:24] or "app"
    if db().one("SELECT 1 FROM app_profiles WHERE id=?", (aid,)):
        aid = f"{aid}_{secrets.token_hex(2)}"
    db().x("""INSERT INTO app_profiles(id,name,category,adguard_services,domains,ports,confidence,false_positive,source,builtin,updated_at)
              VALUES(?,?,?,?,?,?,?,?,?,0,?)""",
           (aid, body.name, body.category, json.dumps(body.adguard_services), json.dumps(body.domains),
            json.dumps(body.ports), body.confidence, body.false_positive, "Added by administrator", time.time()))
    rt().profiles = {p["id"]: p for p in rt().app_profiles()}
    db().audit(user["username"], user["ip"], "app.create", body.name)
    return {"id": aid}


def _validate_app(body: AppProfileIn):
    for d in body.domains:
        if not DOMAIN_RE.match(d.lower()):
            raise HTTPException(422, f"Not a valid domain: {d}")
    for p in body.ports:
        if p.get("proto") not in ("tcp", "udp") or not re.match(r"^\d{1,5}(-\d{1,5})?$", str(p.get("ports", ""))):
            raise HTTPException(422, "Ports need a protocol (tcp/udp) and a port or range like 6881-6889.")
    for s in body.adguard_services:
        if not re.match(r"^[a-z0-9_]{1,40}$", s):
            raise HTTPException(422, f"Not a valid AdGuard service id: {s}")


@app.get("/api/services", tags=["filtering"])
def list_services(user=Depends(require_user)):
    return rt().services_catalog()


@app.get("/api/categories", tags=["filtering"])
def list_categories(user=Depends(require_user)):
    svc = rt().services_catalog()
    out = []
    for cid, c in policy.CATEGORIES.items():
        members = [s["name"] for s in svc if s["group"] in c["groups"]]
        out.append({"id": cid, **c, "services": members,
                    "available": bool(members or c["features"] or c["apps"])})
    for r in db().q("SELECT * FROM custom_categories ORDER BY name"):
        doms = json.loads(r["domains"])
        out.append({"id": f"custom:{r['id']}", "name": r["name"], "custom": True, "domains": doms, "services": [],
                    "method": "DNS/domain-based (your list)", "confidence": "high", "source": "Administrator",
                    "available": True, "features": [], "groups": [], "apps": []})
    return out


@app.post("/api/custom-categories", tags=["filtering"])
def add_custom_category(body: CustomCategoryIn, user=Depends(require_admin)):
    doms = sorted({d.strip().lower() for d in body.domains if d.strip()})
    bad = [d for d in doms if not DOMAIN_RE.match(d)]
    if bad or not doms:
        raise HTTPException(422, "Add one valid domain per line." + (f" Problem: {bad[0]}" if bad else ""))
    cid = db().x("INSERT INTO custom_categories(name,domains) VALUES(?,?)", (body.name, json.dumps(doms)))
    db().audit(user["username"], user["ip"], "category.create", body.name)
    return {"id": f"custom:{cid}"}


@app.delete("/api/custom-categories/{cid}", tags=["filtering"])
def del_custom_category(cid: str, user=Depends(require_admin)):
    # accepts the id as returned by POST /api/custom-categories ("custom:3") or the bare number
    num = cid.removeprefix("custom:")
    if not num.isdigit():
        raise HTTPException(422, "Unknown category id.")
    cid = int(num)
    old = db().one("SELECT * FROM custom_categories WHERE id=?", (cid,))
    db().x("DELETE FROM custom_categories WHERE id=?", (cid,))
    db().audit(user["username"], user["ip"], "category.delete", (old or {}).get("name"), old=old)
    kick_reconcile()
    return {"ok": True}


@app.get("/api/domain-rules", tags=["filtering"])
def list_domain_rules(user=Depends(require_user)):
    rows = db().q("SELECT * FROM domain_rules ORDER BY kind, domain")
    for r in rows:
        r["target"] = target_label(r["target_type"], r["target_id"])
    return rows


@app.post("/api/domain-rules", tags=["filtering"])
def add_domain_rule(body: DomainRuleIn, user=Depends(require_admin)):
    tid = check_target(body.target_type, body.target_id)
    rid = db().x("INSERT INTO domain_rules(kind,domain,target_type,target_id,note,created_at) VALUES(?,?,?,?,?,?)",
                 (body.kind, body.domain, body.target_type, tid, body.note, time.time()))
    db().audit(user["username"], user["ip"], f"domain.{body.kind}", body.domain, new=body.model_dump())
    kick_reconcile()
    return {"id": rid}


@app.delete("/api/domain-rules/{rid}", tags=["filtering"])
def del_domain_rule(rid: int, user=Depends(require_admin)):
    old = db().one("SELECT * FROM domain_rules WHERE id=?", (rid,))
    db().x("DELETE FROM domain_rules WHERE id=?", (rid,))
    db().audit(user["username"], user["ip"], f"domain.{(old or {}).get('kind', 'rule')}.delete", (old or {}).get("domain"), old=old)
    kick_reconcile()
    return {"ok": True}


# ============================================================ API docs (signed-in users only) and favicon
@app.get("/api/openapi.json", include_in_schema=False)
def openapi_schema(user=Depends(require_user)):
    return JSONResponse(app.openapi())


@app.get("/api/docs", include_in_schema=False)
def api_docs(request: Request):
    if not current_session(request):
        return RedirectResponse("/login", status_code=303)
    from fastapi.openapi.docs import get_swagger_ui_html
    return get_swagger_ui_html(openapi_url="/api/openapi.json", title="Family Firewall API")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return RedirectResponse("/static/img/shield.svg", status_code=301)


# ============================================================ traffic & DNS
@app.get("/api/traffic/live", tags=["traffic"])
def traffic_live(user=Depends(require_user)):
    r = rt()
    with r.lock:
        pts = [{"ts": t, "up_bps": u, "down_bps": d} for t, u, d in r.live]
        rates = dict(r.rates)
    return {"points": pts, "devices": rates}


@app.get("/api/traffic/series", tags=["traffic"])
def traffic_series(range: Literal["24h", "7d", "30d", "12m"] = "24h", device_id: Optional[str] = None,
                   user=Depends(require_user)):
    now = int(time.time())
    dev = " AND device_id=?" if device_id else ""
    a = [device_id] if device_id else []
    if range == "24h":
        rows = db().q(f"SELECT (ts/600)*600 t, SUM(up) up, SUM(down) down FROM traffic_samples WHERE ts>=?{dev} GROUP BY t ORDER BY t",
                      [now - 86400] + a)
        if len(rows) < 12:
            rows = db().q(f"SELECT ts t, SUM(up) up, SUM(down) down FROM traffic_hourly WHERE ts>=?{dev} GROUP BY t ORDER BY t",
                          [now - 86400] + a)
        return {"bucket": "10m", "points": rows}
    if range == "7d":
        rows = db().q(f"SELECT ts t, SUM(up) up, SUM(down) down FROM traffic_hourly WHERE ts>=?{dev} GROUP BY t ORDER BY t",
                      [now - 7 * 86400] + a)
        return {"bucket": "1h", "points": rows}
    if range == "30d":
        start = (dt.date.today() - dt.timedelta(days=30)).isoformat()
        rows = db().q(f"SELECT day t, SUM(up) up, SUM(down) down FROM traffic_daily WHERE day>=?{dev} GROUP BY day ORDER BY day",
                      [start] + a)
        return {"bucket": "1d", "points": rows}
    start = (dt.date.today() - dt.timedelta(days=365)).isoformat()
    rows = db().q(f"SELECT substr(day,1,7) t, SUM(up) up, SUM(down) down FROM traffic_daily WHERE day>=?{dev} GROUP BY t ORDER BY t",
                  [start] + a)
    return {"bucket": "1mo", "points": rows}


@app.get("/api/traffic/devices", tags=["traffic"])
def traffic_devices(range: Literal["today", "week", "month"] = "today", user=Depends(require_user)):
    since = {"today": local_midnight_ts(), "week": local_midnight_ts(6), "month": local_midnight_ts(29)}[range]
    people, groups = lookups()
    devs = {d["id"]: d for d in db().q("SELECT * FROM devices")}
    cutoff_min = db().one("SELECT MIN(ts) m FROM traffic_samples")["m"] or time.time()
    agg: dict[str, list[int]] = {}
    if since < cutoff_min:
        for r in db().q("SELECT device_id, SUM(up) u, SUM(down) d FROM traffic_hourly WHERE ts>=? AND ts<? GROUP BY device_id",
                        (since, int(cutoff_min // 3600) * 3600)):
            agg[r["device_id"]] = [r["u"], r["d"]]
        since = int(cutoff_min // 3600) * 3600
    for r in db().q("SELECT device_id, SUM(up) u, SUM(down) d FROM traffic_samples WHERE ts>=? GROUP BY device_id", (since,)):
        a = agg.setdefault(r["device_id"], [0, 0])
        a[0] += r["u"]; a[1] += r["d"]
    total = sum(u + d for u, d in agg.values()) or 1
    out = []
    for did, (u, d) in agg.items():
        dv = devs.get(did, {})
        p = people.get(dv.get("person_id"))
        g = groups.get(dv.get("group_id"))
        out.append({"device_id": did, "name": dv.get("name", "Removed device"), "type": dv.get("type"),
                    "person": p["name"] if p else None, "group": g["name"] if g else None,
                    "up": u, "down": d, "total": u + d, "share": round(100 * (u + d) / total, 1),
                    "rate": rt().rates.get(did, {"up_bps": 0, "down_bps": 0})})
    out.sort(key=lambda x: -x["total"])
    return {"range": range, "total": {"up": sum(x["up"] for x in out), "down": sum(x["down"] for x in out)}, "devices": out}


@app.get("/api/traffic/heatmap", tags=["traffic"])
def traffic_heatmap(device_id: Optional[str] = None, user=Depends(require_user)):
    z = ZoneInfo(CFG.tz)
    dev = " AND device_id=?" if device_id else ""
    rows = db().q(f"SELECT ts, SUM(up+down) b FROM traffic_hourly WHERE ts>=?{dev} GROUP BY ts",
                  [int(time.time()) - 28 * 86400] + ([device_id] if device_id else []))
    grid = [[0.0] * 24 for _ in range(7)]
    cnt = [[0] * 24 for _ in range(7)]
    for r in rows:
        t = dt.datetime.fromtimestamp(r["ts"], z)
        grid[t.weekday()][t.hour] += r["b"]
        cnt[t.weekday()][t.hour] += 1
    return {"grid": [[grid[d][h] / cnt[d][h] if cnt[d][h] else 0 for h in range(24)] for d in range(7)]}


@app.get("/api/traffic/kpis", tags=["traffic"])
def traffic_kpis(user=Depends(require_user)):
    return {"today": totals_since(local_midnight_ts()), "week": totals_since(local_midnight_ts(6)),
            "month": totals_since(local_midnight_ts(29)),
            "sources": {"bytes": "Per-device nftables counters on routed internet traffic (LAN-to-LAN traffic is not routed by the Pi and is not counted).",
                        "dns": "AdGuard Home statistics (last 24 hours by default)."}}


@app.get("/api/dns/summary", tags=["traffic"])
def dns_summary(user=Depends(require_user)):
    try:
        st = rt().adguard.stats()
    except AdGuardError as exc:
        raise HTTPException(503, str(exc))
    ipname = {d["ip"]: d["name"] for d in db().q("SELECT ip,name FROM devices WHERE ip IS NOT NULL")}
    flat = lambda lst: [{"key": k, "count": v} for item in (lst or []) for k, v in item.items()]  # noqa: E731
    clients = flat(st.get("top_clients"))
    for c in clients:
        c["name"] = ipname.get(c["key"], c["key"])
    return {"queries": st.get("num_dns_queries", 0), "blocked": st.get("num_blocked_filtering", 0),
            "parental": st.get("num_replaced_parental", 0), "safebrowsing": st.get("num_replaced_safebrowsing", 0),
            "safesearch": st.get("num_replaced_safesearch", 0), "avg_ms": round(1000 * st.get("avg_processing_time", 0), 1),
            "top_domains": flat(st.get("top_queried_domains"))[:10], "top_blocked": flat(st.get("top_blocked_domains"))[:10],
            "top_clients": clients[:10], "hourly_queries": st.get("dns_queries", []),
            "hourly_blocked": st.get("blocked_filtering", [])}


@app.get("/api/dns/log", tags=["traffic"])
def dns_log(device_id: Optional[str] = None, blocked: bool = False, limit: int = 100, user=Depends(require_admin)):
    search = ""
    if device_id:
        d = db().one("SELECT ip FROM devices WHERE id=?", (device_id,))
        if not d or not d["ip"]:
            return {"entries": []}
        search = d["ip"]
    try:
        data = rt().adguard.querylog(search=search, limit=min(max(limit, 1), 500), blocked_only=blocked)
    except AdGuardError as exc:
        raise HTTPException(503, str(exc))
    ipname = {d["ip"]: d["name"] for d in db().q("SELECT ip,name FROM devices WHERE ip IS NOT NULL")}
    out = []
    for e in data.get("data", []):
        reason = e.get("reason", "")
        out.append({"time": e.get("time"), "client": ipname.get(e.get("client"), e.get("client")),
                    "domain": (e.get("question") or {}).get("name"), "blocked": reason.startswith("Filtered"),
                    "reason": reason, "rule": ((e.get("rules") or [{}])[0] or {}).get("text", ""),
                    "ms": e.get("elapsedMs")})
    return {"entries": out}


def csv_cell(v):
    """Device names come from DHCP hostnames that any device can choose. A cell starting with = + - @ (or a tab /
    carriage return) is run as a formula by Excel and LibreOffice, so it is prefixed with an apostrophe."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def csv_row(w, row):
    w.writerow([csv_cell(v) for v in row])


# ============================================================ events, audit, reports
@app.get("/api/events", tags=["events"])
def list_events(level: Optional[str] = None, category: Optional[str] = None, q: Optional[str] = None,
                page: int = 1, per_page: int = 50, user=Depends(require_user)):
    where, args = [], []
    if level in ("info", "warning", "critical"):
        where.append("level=?"); args.append(level)
    if category:
        where.append("category=?"); args.append(category[:20])
    if q:
        where.append("message LIKE ?"); args.append(f"%{q[:60]}%")
    w = ("WHERE " + " AND ".join(where)) if where else ""
    per_page = min(max(per_page, 10), 200)
    total = db().one(f"SELECT COUNT(*) n FROM events {w}", args)["n"]
    rows = db().q(f"SELECT * FROM events {w} ORDER BY ts DESC LIMIT ? OFFSET ?", args + [per_page, (max(page, 1) - 1) * per_page])
    return {"total": total, "page": page, "per_page": per_page, "events": rows}


@app.post("/api/events/{eid}/ack", tags=["events"])
def ack_event(eid: int, user=Depends(require_admin)):
    db().x("UPDATE events SET acknowledged=1 WHERE id=?", (eid,))
    return {"ok": True}


@app.get("/api/audit", tags=["events"])
def audit_log(page: int = 1, user=Depends(require_admin)):
    total = db().one("SELECT COUNT(*) n FROM audit_log")["n"]
    rows = db().q("SELECT * FROM audit_log ORDER BY ts DESC LIMIT 50 OFFSET ?", ((max(page, 1) - 1) * 50,))
    return {"total": total, "page": page, "per_page": 50, "entries": rows}


@app.get("/api/reports/summary", tags=["reports"])
def report(period: Literal["day", "week"] = "day", format: Literal["json", "csv"] = "json", user=Depends(require_user)):
    since = local_midnight_ts(0 if period == "day" else 6)
    usage = traffic_devices("today" if period == "day" else "week", user)
    new_devices = db().q("SELECT name,mac,ip,first_seen FROM devices WHERE first_seen>=? ORDER BY first_seen", (since,))
    pol_events = db().q("SELECT ts,message FROM events WHERE category='policy' AND ts>=? ORDER BY ts DESC LIMIT 200", (since,))
    alerts = db().q("SELECT ts,level,message FROM events WHERE level<>'info' AND ts>=? ORDER BY ts DESC", (since,))
    try:
        dns = dns_summary(user)
    except HTTPException:
        dns = None
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["device", "person", "group", "download_bytes", "upload_bytes", "total_bytes", "share_percent"])
        for d in usage["devices"]:
            csv_row(w, [d["name"], d["person"] or "", d["group"] or "", d["down"], d["up"], d["total"], d["share"]])
        return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="ff-usage-{period}.csv"'})
    return {"period": period, "since": since, "generated_at": time.time(), "usage": usage, "dns": dns,
            "new_devices": new_devices, "policy_activity": pol_events, "alerts": alerts,
            "system": rt().health.get("system"), "wan": rt().health.get("wan")}


@app.get("/api/export/devices.csv", tags=["reports"])
def export_devices(user=Depends(require_admin)):
    people, groups = lookups()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["name", "type", "person", "group", "mac", "ip", "reserved_ip", "hostname", "vendor", "first_seen", "last_seen", "protected"])
    for d in db().q("SELECT * FROM devices ORDER BY name"):
        csv_row(w, [d["name"], d["type"], (people.get(d["person_id"]) or {}).get("name", ""),
                    (groups.get(d["group_id"]) or {}).get("name", ""), d["mac"], d["ip"], d["reserved_ip"] or "",
                    d["hostname"], d["vendor"], _iso(d["first_seen"]), _iso(d["last_seen"]), d["protected"]])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="ff-devices.csv"'})


def _iso(ts):
    return dt.datetime.fromtimestamp(ts, ZoneInfo(CFG.tz)).isoformat(timespec="minutes") if ts else ""


# ============================================================ settings, backup, system
@app.get("/api/settings", tags=["settings"])
def get_settings(user=Depends(require_user)):
    keys = ["unknown_device_policy", "malware_protection", "kiosk_show_names", "traffic_alert_gb_day",
            "emergency_allowlist", "retention"]
    from .runtime import DEFAULT_RETENTION
    s = {k: db().get_setting(k) for k in keys}
    s["retention"] = {**DEFAULT_RETENTION, **(s.get("retention") or {})}
    s["network"] = {"mode": CFG.mode, "lan_if": CFG.lan_if, "wan_if": CFG.wan_if if CFG.mode == "gateway" else None,
                    "pi_ip": CFG.pi_ip, "lan_cidr": CFG.lan_cidr, "upstream_gw": CFG.upstream_gw if CFG.mode == "single" else None,
                    "dhcp_range": f"{CFG.dhcp_start} to {CFG.dhcp_end}", "tz": CFG.tz, "fail_mode": CFG.fail_mode,
                    "mgmt_access": CFG.mgmt_access, "https": CFG.https}
    s["backups"] = db().q("SELECT * FROM backups ORDER BY ts DESC LIMIT 10")
    return s


@app.put("/api/settings", tags=["settings"])
def put_settings(body: SettingsIn, user=Depends(require_admin)):
    ch = body.model_dump(exclude_none=True)
    if "emergency_allowlist" in ch:
        doms = [d.strip().lower() for d in ch["emergency_allowlist"] if d.strip()]
        bad = [d for d in doms if not DOMAIN_RE.match(d)]
        if bad:
            raise HTTPException(422, f"Not a valid domain: {bad[0]}")
        ch["emergency_allowlist"] = doms
    if "retention" in ch:
        from .runtime import DEFAULT_RETENTION
        r = {k: int(v) for k, v in ch["retention"].items() if k in DEFAULT_RETENTION}
        if any(v < 1 or v > 3650 for v in r.values()):
            raise HTTPException(422, "Retention must be between 1 and 3650 days.")
        ch["retention"] = r
    for k, v in ch.items():
        old = db().get_setting(k)
        db().set_setting(k, v)
        db().audit(user["username"], user["ip"], "settings.update", k, old=old, new=v)
    kick_reconcile()
    return {"ok": True}


@app.get("/api/backup", tags=["settings"])
def download_backup(user=Depends(require_admin)):
    data = backup.export(db())
    db().audit(user["username"], user["ip"], "backup.download")
    return Response(json.dumps(data, indent=1, default=str), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{time.strftime("ff-backup-%Y%m%d-%H%M.json")}"'})


@app.post("/api/backup/now", tags=["settings"])
def backup_now(user=Depends(require_admin)):
    p = backup.write_file(db(), CFG.backup_dir, f"manual by {user['username']}")
    db().audit(user["username"], user["ip"], "backup.save", p.name)
    return {"ok": True, "file": p.name, "size": p.stat().st_size}


@app.post("/api/restore", tags=["settings"])
async def restore(request: Request, user=Depends(require_admin)):
    raw = await request.body()
    if len(raw) > 20 * 1024 * 1024:
        raise HTTPException(413, "Backup file is too large.")
    try:
        data = json.loads(raw)
        backup.validate(data)
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, str(exc))
    backup.write_file(db(), CFG.backup_dir, "automatic, before restore")
    counts = backup.restore(db(), data)
    rt().profiles = {p["id"]: p for p in rt().app_profiles()}
    db().audit(user["username"], user["ip"], "backup.restore", new=counts)
    rt().reconcile(force=True)
    return {"ok": True, "restored": counts}


@app.get("/api/system/health", tags=["system"])
def system_health(user=Depends(require_user)):
    r = rt()
    try:
        fw = r.policyd.status()
    except PolicydError as exc:
        fw = {"ok": False, "error": str(exc)}
    from . import sysinfo
    ifaces = [sysinfo.iface(CFG.lan_if)] + ([sysinfo.iface(CFG.wan_if)] if CFG.mode == "gateway" else [])
    return {"health": r.health, "firewall": fw, "interfaces": ifaces, "mode": CFG.mode, "fail_mode": CFG.fail_mode,
            "db_size": CFG.db_path.stat().st_size if CFG.db_path.exists() else 0,
            "leases": len(inventory.parse_leases(CFG.leases_file))}


@app.post("/api/system/reapply", tags=["system"])
def reapply(user=Depends(require_admin)):
    res = rt().reconcile(force=True)
    db().audit(user["username"], user["ip"], "firewall.reapply")
    return res


@app.post("/api/system/rollback", tags=["system"])
def rollback(user=Depends(require_admin)):
    try:
        res = rt().policyd.rollback()
    except PolicydError as exc:
        raise HTTPException(503, str(exc))
    db().audit(user["username"], user["ip"], "firewall.rollback", result="ok" if res.get("ok") else "failed")
    return res


# ============================================================ kiosk
@app.get("/api/kiosk", tags=["kiosk"])
def kiosk(request: Request):
    """Minimal health KPIs for the Pi's own screen. Open only to the Pi itself (no proxy) or a signed-in admin."""
    if not is_local_kiosk(request) and not current_session(request):
        raise HTTPException(401, "Kiosk data is only served to the Pi's own screen.")
    r = rt()
    live = list(r.live)[-1] if r.live else (time.time(), 0, 0)
    spark = [p[2] for p in list(r.live)[-60:]]
    devs = db().q("SELECT id,name,online FROM devices WHERE disabled=0")
    blocked = [d for d in devs if (r.effective.get(d["id"]) or {}).get("internet") == "blocked"]
    show = bool(db().get_setting("kiosk_show_names", False))
    try:
        st = r.adguard.stats()
        dns = {"queries": st.get("num_dns_queries", 0), "blocked": st.get("num_blocked_filtering", 0)}
    except AdGuardError:
        dns = None
    sysd = r.health.get("system", {})
    alerts = db().one("SELECT COUNT(*) n FROM events WHERE level='critical' AND acknowledged=0 AND ts>?", (time.time() - 86400,))["n"]
    return {"wan": r.health.get("wan", {}), "now": {"up_bps": live[1], "down_bps": live[2]}, "spark": spark,
            "devices_online": sum(1 for d in devs if d["online"]), "devices_total": len(devs),
            "paused": len(blocked), "paused_names": [d["name"] for d in blocked][:4] if show else [],
            "dns": dns, "today": totals_since(local_midnight_ts()),
            "cpu": sysd.get("cpu"), "temp_c": sysd.get("temp_c"), "mem": (sysd.get("memory") or {}).get("percent"),
            "disk": (sysd.get("disk") or {}).get("percent"), "uptime": sysd.get("uptime"),
            "firewall_ok": r.health.get("policyd", {}).get("ok", False), "dns_ok": r.health.get("dns", {}).get("ok", False),
            "dhcp_ok": r.health.get("dhcp", {}).get("ok"), "alerts": alerts, "pi_ip": CFG.pi_ip,
            "emergency": bool(db().get_setting("emergency_lockdown", False)), "tz": CFG.tz}


def run():
    import uvicorn
    host = "0.0.0.0" if CFG.demo else "127.0.0.1"
    uvicorn.run(app, host=host, port=int(CFG.extra.get("FF_WEB_PORT", 8080)), proxy_headers=False, log_level="info")


if __name__ == "__main__":
    run()
