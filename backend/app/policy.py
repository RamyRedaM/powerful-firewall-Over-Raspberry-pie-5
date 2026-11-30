"""The single policy engine. Every enforcement decision is made here.

Precedence (first level that decides wins, for internet access):
  0. Protected admin device   -> never restricted
  1. Emergency lockdown       -> blocked
  2. Device level             -> active temporary override, then active policies
  3. Group level              -> same
  4. Whole-network level      -> same
  5. Unknown-device default   -> block new, unapproved devices if configured

Inside one level: a temporary override beats a policy (the newest override
wins). Among policies the highest priority wins; at equal priority a block
beats an allow. An "allow" policy is the visible, deliberate exception.

Apps and content categories are layered from the whole network, then group,
then device: at each level "allow" removes what lower levels blocked, then
that level's own blocks are added (so at the same level block wins).
"""
from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass, field

from . import schedule as sch

# Content categories and how they are enforced. "groups" are AdGuard Home
# blocked-service groups, resolved at runtime against the installed version.
CATEGORIES: dict[str, dict] = {
    "adult": {"name": "Adult content", "groups": [], "features": ["parental", "safe_search"], "apps": [],
              "method": "DNS: AdGuard parental-control lookup + forced Safe Search",
              "confidence": "medium", "source": "AdGuard parental control service (needs internet)"},
    "malware": {"name": "Malware and phishing", "groups": [], "features": ["safebrowsing"], "apps": [],
                "method": "DNS: AdGuard Safe Browsing lookup", "confidence": "medium",
                "source": "AdGuard Safe Browsing service (needs internet)"},
    "gambling": {"name": "Gambling", "groups": ["gambling"], "features": [], "apps": [],
                 "method": "DNS: AdGuard service group", "confidence": "medium", "source": "AdGuard hostlists registry"},
    "social": {"name": "Social media", "groups": ["social_network"], "features": [], "apps": [],
               "method": "DNS: AdGuard service group", "confidence": "medium", "source": "AdGuard hostlists registry"},
    "games": {"name": "Online games", "groups": ["gaming"], "features": [], "apps": [],
              "method": "DNS: AdGuard service group", "confidence": "medium", "source": "AdGuard hostlists registry"},
    "streaming": {"name": "Video streaming", "groups": ["streaming"], "features": [], "apps": [],
                  "method": "DNS: AdGuard service group", "confidence": "medium", "source": "AdGuard hostlists registry"},
    "messaging": {"name": "Messaging", "groups": ["messenger"], "features": [], "apps": [],
                  "method": "DNS: AdGuard service group", "confidence": "medium", "source": "AdGuard hostlists registry"},
    "dating": {"name": "Dating", "groups": ["dating"], "features": [], "apps": [],
               "method": "DNS: AdGuard service group", "confidence": "medium", "source": "AdGuard hostlists registry"},
    "shopping": {"name": "Shopping", "groups": ["shopping"], "features": [], "apps": [],
                 "method": "DNS: AdGuard service group", "confidence": "medium", "source": "AdGuard hostlists registry"},
    "ai": {"name": "AI chatbots", "groups": ["ai"], "features": [], "apps": [],
           "method": "DNS: AdGuard service group", "confidence": "medium", "source": "AdGuard hostlists registry"},
    "p2p": {"name": "Torrents / P2P", "groups": [], "features": [], "apps": ["bittorrent"],
            "method": "DNS tracker list + default ports", "confidence": "low", "source": "Manual list"},
    "vpn": {"name": "VPN and proxy", "groups": ["privacy"], "features": [], "apps": ["vpn"],
            "method": "DNS service group + standard VPN ports", "confidence": "low",
            "source": "AdGuard hostlists registry + IANA ports"},
}

INTERNET_ACTIONS = ("block_internet", "allow_internet")


@dataclass
class Ctx:
    tz: str
    devices: list[dict]
    policies: list[dict]
    overrides: list[dict]
    schedules: dict[int, dict]
    holidays: set[str]
    emergency: bool = False
    unknown_policy: str = "allow"   # allow | block
    custom_categories: dict[str, dict] = field(default_factory=dict)


def load_ctx(db, tz: str) -> Ctx:
    pols = db.q("SELECT * FROM policies WHERE enabled=1")
    for p in pols:
        p["params"] = json.loads(p["params"] or "{}")
    return Ctx(
        tz=tz,
        devices=db.q("SELECT * FROM devices WHERE disabled=0"),
        policies=pols,
        overrides=db.q("SELECT * FROM overrides WHERE cancelled=0 AND ends_at > ?", (dt.datetime.now().timestamp() - 86400,)),
        schedules={s["id"]: s for s in db.q("SELECT * FROM schedules")},
        holidays={r["date"] for r in db.q("SELECT date FROM schedule_exceptions")},
        emergency=bool(db.get_setting("emergency_lockdown", False)),
        unknown_policy=db.get_setting("unknown_device_policy", "allow"),
        custom_categories={f"custom:{r['id']}": {"name": r["name"], "domains": json.loads(r["domains"])}
                           for r in db.q("SELECT * FROM custom_categories")},
    )


def _ts(now: dt.datetime) -> float:
    return now.timestamp()


def policy_active(p: dict, now: dt.datetime, ctx: Ctx) -> bool:
    if not p.get("enabled", 1):
        return False
    if p.get("expires_at") and p["expires_at"] <= _ts(now):
        return False
    sid = p.get("schedule_id")
    if sid:
        s = ctx.schedules.get(sid)
        if not s:
            return False
        return sch.schedule_active(s, now, ctx.tz, ctx.holidays)
    return True


def override_active(o: dict, now: dt.datetime) -> bool:
    return not o.get("cancelled") and o["starts_at"] <= _ts(now) < o["ends_at"]


def _levels(device: dict):
    yield "device", device["id"]
    if device.get("group_id"):
        yield "group", str(device["group_id"])
    yield "all", None


def _matches(item: dict, level: str, tid) -> bool:
    if item["target_type"] != level:
        return False
    return level == "all" or str(item.get("target_id")) == str(tid)


def evaluate(ctx: Ctx, device: dict, now: dt.datetime) -> dict:
    res = {"internet": "allowed", "reason": "No restriction applies", "decided_by": None,
           "apps": [], "categories": [], "safe_search": False, "sources": []}
    if device.get("direct"):
        res["reason"] = "Sent directly to the router (not filtered, not counted)"
        res["decided_by"] = {"level": "direct"}
        return res
    if device.get("protected"):
        res["reason"] = "Protected admin device (never restricted)"
        res["decided_by"] = {"level": "protected"}
        return res

    # ---------- internet access ----------
    decided = False
    if ctx.emergency:
        res.update(internet="blocked", reason="Emergency lockdown is on", decided_by={"level": "emergency"})
        decided = True
    if not decided:
        for level, tid in _levels(device):
            ovs = [o for o in ctx.overrides if _matches(o, level, tid) and override_active(o, now)]
            if ovs:
                o = max(ovs, key=lambda o: (o["created_at"], o["id"]))
                until = dt.datetime.fromtimestamp(o["ends_at"], dt.timezone.utc)
                if o["kind"] == "pause":
                    res.update(internet="blocked", reason=f"Paused until {_hm(until, ctx.tz)}")
                else:
                    res.update(internet="allowed", reason=f"Exception: allowed until {_hm(until, ctx.tz)}")
                res["decided_by"] = {"level": level, "override_id": o["id"]}
                decided = True
                break
            pols = [p for p in ctx.policies if p["action"] in INTERNET_ACTIONS and _matches(p, level, tid)
                    and policy_active(p, now, ctx)]
            if pols:
                top = max(p["priority"] for p in pols)
                tops = [p for p in pols if p["priority"] == top]
                blocks = [p for p in tops if p["action"] == "block_internet"]
                p = blocks[0] if blocks else tops[0]
                res.update(internet="blocked" if blocks else "allowed",
                           reason=f"{'Blocked' if blocks else 'Allowed'} by '{p['name']}' ({level} rule)",
                           decided_by={"level": level, "policy_id": p["id"]})
                decided = True
                break
    if not decided and not device.get("approved") and ctx.unknown_policy == "block":
        res.update(internet="blocked", reason="New device waiting for approval", decided_by={"level": "default"})

    # ---------- apps / categories / safe search ----------
    apps: set[str] = set()
    cats: set[str] = set()
    for level, tid in reversed(list(_levels(device))):
        lv = [p for p in ctx.policies if _matches(p, level, tid) and p["action"] not in INTERNET_ACTIONS
              and policy_active(p, now, ctx)]
        for p in lv:
            if p["action"] == "allow_apps":
                apps -= set(p["params"].get("apps", []))
            elif p["action"] == "allow_categories":
                cats -= set(p["params"].get("categories", []))
        for p in lv:
            if p["action"] == "block_apps":
                apps |= set(p["params"].get("apps", []))
            elif p["action"] == "block_categories":
                cats |= set(p["params"].get("categories", []))
            elif p["action"] == "safe_search":
                res["safe_search"] = True
        for p in lv:
            res["sources"].append({"policy_id": p["id"], "name": p["name"], "level": level, "action": p["action"]})
    if "adult" in cats:
        res["safe_search"] = True
    res["apps"] = sorted(apps)
    res["categories"] = sorted(cats)
    return res


def _hm(t: dt.datetime, tz: str) -> str:
    from zoneinfo import ZoneInfo
    local = t.astimezone(ZoneInfo(tz))
    today = dt.datetime.now(ZoneInfo(tz)).date()
    return local.strftime("%H:%M") if local.date() == today else local.strftime("%a %H:%M")


def _signature(r: dict) -> tuple:
    return (r["internet"], tuple(r["apps"]), tuple(r["categories"]), r["safe_search"])


def next_transition(ctx: Ctx, device: dict, now: dt.datetime, horizon_days: int = 8) -> dict | None:
    """First instant after `now` where the device's effective policy changes."""
    cands: set[dt.datetime] = set()
    end = now + dt.timedelta(days=horizon_days)
    for p in ctx.policies:
        if p.get("schedule_id") and p["schedule_id"] in ctx.schedules:
            cands.update(sch.boundaries(ctx.schedules[p["schedule_id"]], now, ctx.tz, horizon_days))
        if p.get("expires_at"):
            cands.add(dt.datetime.fromtimestamp(p["expires_at"], dt.timezone.utc))
    for o in ctx.overrides:
        for t in (o["starts_at"], o["ends_at"]):
            cands.add(dt.datetime.fromtimestamp(t, dt.timezone.utc))
    base = _signature(evaluate(ctx, device, now))
    for t in sorted(c for c in cands if now < c <= end):
        r = evaluate(ctx, device, t + dt.timedelta(seconds=1))
        if _signature(r) != base:
            return {"at": t.timestamp(), "internet": r["internet"], "reason": r["reason"],
                    "apps": r["apps"], "categories": r["categories"]}
    return None
