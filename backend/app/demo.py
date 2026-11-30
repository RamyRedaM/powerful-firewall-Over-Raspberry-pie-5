"""Demo mode: run the real dashboard and policy engine on any PC with simulated data.

    FF_DEMO=1 python -m backend.app.main

Nothing touches the network or firewall. The policy daemon, AdGuard Home and
Pi sensors are replaced with simulators; the database, policy engine,
scheduler, API and UI are the real ones.
"""
from __future__ import annotations

import datetime as dt
import json
import math
import random
import time
import uuid
from zoneinfo import ZoneInfo

from .runtime import Runtime

SERVICES = [
    ("youtube", "YouTube", "streaming"), ("netflix", "Netflix", "streaming"), ("twitch", "Twitch", "streaming"),
    ("disneyplus", "Disney+", "streaming"), ("tiktok", "TikTok", "social_network"),
    ("instagram", "Instagram", "social_network"), ("facebook", "Facebook", "social_network"),
    ("snapchat", "Snapchat", "social_network"), ("reddit", "Reddit", "social_network"),
    ("whatsapp", "WhatsApp", "messenger"), ("discord", "Discord", "messenger"), ("telegram", "Telegram", "messenger"),
    ("roblox", "Roblox", "gaming"), ("minecraft", "Minecraft", "gaming"), ("steam", "Steam", "gaming"),
    ("epic_games", "Epic Games", "gaming"), ("playstation", "PlayStation", "gaming"), ("xboxlive", "Xbox Live", "gaming"),
    ("tinder", "Tinder", "dating"), ("betfair", "Betfair", "gambling"), ("amazon", "Amazon", "shopping"),
    ("chatgpt", "ChatGPT", "ai"), ("nordvpn", "NordVPN", "privacy"),
]

DOMAINS = ["www.google.com", "i.ytimg.com", "rr3---sn.googlevideo.com", "graph.instagram.com", "api2.branch.io",
           "app-measurement.com", "roblox.com", "apis.roblox.com", "edge-chat.instagram.com", "netflix.com",
           "occ-0-1.nflxso.net", "clients4.google.com", "time.apple.com", "gateway.icloud.com", "doubleclick.net",
           "googleads.g.doubleclick.net", "tiktokv.com", "v16m.tiktokcdn.com", "discord.com", "teams.microsoft.com"]

# name, hostname, mac, ip, type, person, group, rate (Mbit/s typical), protected, reserved
DEVICES = [
    ("Dad's laptop", "ramy-thinkpad", "3c:22:fb:10:aa:01", "192.168.1.20", "laptop", "Dad", "Adults", 6, 1, 1),
    ("Dad's phone", "ramy-iphone", "f2:18:98:2c:aa:02", "192.168.1.21", "phone", "Dad", "Adults", 2, 1, 1),
    ("Mum's phone", "galaxy-s25", "a4:6c:f1:22:aa:03", "192.168.1.22", "phone", "Mum", "Adults", 3, 0, 1),
    ("Mum's iPad", "ipad-air", "be:4e:21:90:aa:04", "192.168.1.23", "tablet", "Mum", "Adults", 1.5, 0, 1),
    ("Omar's tablet", "omar-tab", "d8:3a:dd:11:aa:05", "192.168.1.40", "tablet", "Omar", "Children", 4, 0, 1),
    ("Omar's PS5", "ps5-omar", "00:d9:d1:7a:aa:06", "192.168.1.41", "console", "Omar", "Children", 9, 0, 1),
    ("Lina's phone", "lina-iphone", "6e:91:3a:05:aa:07", "192.168.1.42", "phone", "Lina", "Children", 2.5, 0, 1),
    ("Lina's laptop", "lina-macbook", "f0:18:98:5b:aa:08", "192.168.1.43", "laptop", "Lina", "Children", 3, 0, 1),
    ("Living room TV", "bravia-tv", "fc:f1:52:2e:aa:09", "192.168.1.60", "tv", None, "IoT", 12, 0, 1),
    ("Kitchen speaker", "echo-kitchen", "68:54:fd:31:aa:10", "192.168.1.61", "iot", None, "IoT", 0.3, 0, 1),
    ("Door camera", "ring-door", "34:3e:a4:77:aa:11", "192.168.1.62", "iot", None, "IoT", 0.8, 0, 1),
    ("Galaxy-A15", "Galaxy-A15", "9a:11:c0:fe:aa:12", "192.168.1.131", "phone", None, None, 1, 0, 0),
]


class FakePolicyd:
    def __init__(self, rt_ref):
        self.rt_ref = rt_ref
        self.counters_v: dict[str, float] = {}
        self.last = time.time()
        self.state: dict = {}

    def apply(self, state):
        self.state = state
        return {"ok": True, "duration_ms": 38}

    def set_reservations(self, hosts):
        return {"ok": True, "count": len(hosts)}

    def rollback(self):
        return {"ok": True}

    def sets(self):
        return {"ok": True, "sets": {"blocked_v4": [b["ip"] for b in self.state.get("blocked", []) if b.get("ip")],
                                     "blocked_mac": [b["mac"] for b in self.state.get("blocked", []) if b.get("mac")],
                                     "protected_v4": [b["ip"] for b in self.state.get("protected", []) if b.get("ip")],
                                     "protected_mac": [b["mac"] for b in self.state.get("protected", []) if b.get("mac")]}}

    def status(self):
        n = len(self.state.get("blocked", []))
        return {"ok": True, "mode": "single", "fail_mode": "closed", "table_loaded": True,
                "last_apply": {"ok": True, "ts": time.time() - 9, "duration_ms": 38},
                "rule_counters": {"blocked_out": 1520 * (n + 1), "blocked_in": 980, "dns_redirect_udp": 4312,
                                  "dot_block": 211, "ipv6_drop": 0, "forward_drop": 37, "input_drop": 1290}}

    def counters(self):
        now = time.time()
        el = now - self.last
        self.last = now
        blocked_ips = {b.get("ip") for b in self.state.get("blocked", [])}
        local_h = dt.datetime.now(ZoneInfo("Asia/Dubai")).hour
        day_factor = 0.25 + 0.75 * max(0, math.sin((local_h - 7) / 16 * math.pi))
        for d in DEVICES:
            ip, rate = d[3], d[7]
            if ip in blocked_ips or d[0] == "Door camera":
                continue
            burst = random.uniform(0.3, 1.8) * day_factor
            dn = rate * 1e6 / 8 * el * burst
            self.counters_v[f"dn {ip}"] = self.counters_v.get(f"dn {ip}", 0) + dn
            self.counters_v[f"up {ip}"] = self.counters_v.get(f"up {ip}", 0) + dn * random.uniform(0.06, 0.18)
        return {"ok": True, "ts": now, "counters": {k: int(v) for k, v in self.counters_v.items()}}


class FakeAdGuard:
    def __init__(self):
        self.clients_v: dict[str, dict] = {}
        self.rules: list[str] = []

    def status(self):
        return {"running": True, "protection_enabled": True, "version": "v0.107.69 (demo)"}

    def services(self):
        return {"blocked_services": [{"id": i, "name": n, "group_id": g} for i, n, g in SERVICES]}

    def clients(self):
        return {"clients": list(self.clients_v.values())}

    def add_client(self, c):
        self.clients_v[c["name"]] = c

    def update_client(self, name, c):
        self.clients_v[name] = c

    def delete_client(self, name):
        self.clients_v.pop(name, None)

    def set_rules(self, rules):
        self.rules = rules

    def stats(self):
        rnd = random.Random(int(time.time() // 300))
        q = 48210 + rnd.randint(0, 400)
        return {"num_dns_queries": q, "num_blocked_filtering": int(q * 0.183), "num_replaced_parental": 41,
                "num_replaced_safebrowsing": 6, "num_replaced_safesearch": 133, "avg_processing_time": 0.0071,
                "top_queried_domains": [{d: rnd.randint(300, 3000)} for d in DOMAINS[:10]],
                "top_blocked_domains": [{"doubleclick.net": 2210}, {"googleads.g.doubleclick.net": 1830},
                                        {"app-measurement.com": 1544}, {"tiktokv.com": 902}, {"v16m.tiktokcdn.com": 611},
                                        {"api2.branch.io": 588}, {"apis.roblox.com": 344}],
                "top_clients": [{d[3]: rnd.randint(500, 9000)} for d in DEVICES[:8]],
                "dns_queries": [rnd.randint(1200, 2600) for _ in range(24)],
                "blocked_filtering": [rnd.randint(150, 520) for _ in range(24)]}

    def querylog(self, search="", limit=100, blocked_only=False):
        rnd = random.Random(42)
        out = []
        now = dt.datetime.now(dt.timezone.utc)
        for i in range(min(limit, 60)):
            dom = rnd.choice(DOMAINS)
            dev = rnd.choice(DEVICES)
            blocked = dom in ("doubleclick.net", "googleads.g.doubleclick.net", "tiktokv.com", "app-measurement.com",
                              "apis.roblox.com", "v16m.tiktokcdn.com") or (dev[6] == "Children" and "roblox" in dom)
            if blocked_only and not blocked:
                continue
            if search and search not in (dev[3], dom):
                continue
            out.append({"time": (now - dt.timedelta(seconds=i * 37)).isoformat(), "client": dev[3],
                        "question": {"name": dom, "type": "A"},
                        "reason": "FilteredBlockedService" if blocked else "NotFilteredNotFound",
                        "rules": [{"text": "||" + dom + "^"}] if blocked else [], "elapsedMs": f"{rnd.uniform(1, 30):.1f}"})
        return {"data": out}


def fake_snapshot():
    t = time.time()
    return {"ts": t, "cpu": round(7 + 4 * math.sin(t / 50) + random.uniform(0, 3), 1),
            "memory": {"total": 8 * 1024**3, "used": int(1.37 * 1024**3), "percent": 17.1},
            "disk": {"total": 118 * 1024**3, "used": int(9.6 * 1024**3), "free": int(108.4 * 1024**3), "percent": 8.1},
            "temp_c": round(51 + 2 * math.sin(t / 90), 1),
            "throttled": {"available": True, "raw": "0x0", "flags": []},
            "uptime": 6 * 86400 + 14 * 3600 + 22 * 60, "load": [0.21, 0.18, 0.16]}


class DemoRuntime(Runtime):
    def start(self):
        now = time.time()
        for i in range(90, 0, -1):  # pre-fill 15 minutes of live samples so charts are not empty
            dn = 9e6 + 7e6 * math.sin(i / 9) + random.uniform(0, 4e6)
            self.live.append((now - i * 10, dn * random.uniform(0.08, 0.14), dn))
        super().start()

    def discover(self):
        now = time.time()
        self.db.x("UPDATE devices SET last_seen=?, online=1 WHERE name NOT IN ('Door camera')", (now,))

    def check_health(self):
        self.health["system"] = fake_snapshot()
        self.health["wan"] = {"up": True, "availability_24h": 99.86, "since": time.time() - 3 * 86400 - 5000,
                              "checked": time.time()}
        self.health["dns"] = {"ok": True, "protection": True, "version": "v0.107.69 (demo)", "api_ms": 4}
        self.health["dhcp"] = {"ok": True}
        self.health["ipv6"] = {"lan_global_ipv6": [], "bypass_risk": False}


def seed(db, tz: str):
    if db.get_setting("demo_seeded"):
        return
    now = time.time()
    people = {}
    for name, color in (("Dad", "#7AA7FF"), ("Mum", "#C49BFF"), ("Omar", "#F2B544"), ("Lina", "#4CC9A6")):
        people[name] = db.x("INSERT INTO people(name,color) VALUES(?,?)", (name, color))
    groups = {r["name"]: r["id"] for r in db.q("SELECT id,name FROM groups")}
    ids = {}
    for name, host, mac, ip, typ, person, group, _rate, prot, res in DEVICES:
        did = str(uuid.uuid4())
        ids[name] = did
        db.x("""INSERT INTO devices(id,name,hostname,mac,ip,vendor,type,person_id,group_id,reserved_ip,first_seen,last_seen,
                last_active,online,approved,protected) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
             (did, name, host, mac, ip, "Private (randomized) address" if int(mac[:2], 16) & 2 else "",
              typ, people.get(person), groups.get(group), ip if res else None, now - 40 * 86400, now, now,
              0 if name == "Door camera" else 1, 1 if res else 0, prot))
    db.x("UPDATE devices SET last_seen=?, last_active=? WHERE name='Door camera'", (now - 11000, now - 11000))
    S = lambda n, w: db.x("INSERT INTO schedules(name,windows,skip_holidays,created_at) VALUES(?,?,?,?)",  # noqa: E731
                          (n, json.dumps(w), 1 if "School" in n or "Homework" in n else 0, now))
    bed = S("Bedtime", [{"days": [6, 0, 1, 2, 3], "start": "21:00", "end": "07:00"},
                        {"days": [4, 5], "start": "23:00", "end": "08:00"}])
    homework = S("Homework time", [{"days": [6, 0, 1, 2, 3], "start": "16:00", "end": "18:30"}])
    gaming = S("No gaming on school nights", [{"days": [0, 1, 2, 3], "start": "18:00", "end": "20:00"}])
    P = lambda name, tt, tid, action, params, sid, reason, prio=0: db.x(  # noqa: E731
        """INSERT INTO policies(name,target_type,target_id,action,params,schedule_id,priority,reason,created_by,created_at,updated_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (name, tt, tid, action, json.dumps(params), sid, prio, reason, "admin", now, now))
    P("Kids bedtime", "group", str(groups["Children"]), "block_internet", {}, bed, "Sleep first")
    P("Adult content blocked", "all", None, "block_categories", {"categories": ["adult", "malware", "gambling"]}, None,
      "House rule")
    P("Homework focus", "group", str(groups["Children"]), "block_categories", {"categories": ["social", "streaming"]},
      homework, "Homework before screens")
    P("No gaming on school nights", "device", ids["Omar's PS5"], "block_apps",
      {"apps": ["roblox", "fortnite", "playstation", "minecraft"]}, gaming, "School nights")
    P("TikTok off for Omar", "device", ids["Omar's tablet"], "block_apps", {"apps": ["tiktok"]}, None, "Age 11")
    P("Safe search everywhere", "all", None, "safe_search", {}, None, "")
    db.x("INSERT INTO overrides(target_type,target_id,kind,starts_at,ends_at,reason,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",
         ("device", ids["Lina's phone"], "pause", now - 600, now + 35 * 60, "Dinner time", "admin", now - 600))
    db.x("INSERT INTO schedule_exceptions(date,note) VALUES(?,?)", ("2026-12-02", "UAE National Day"))
    db.x("INSERT INTO schedule_exceptions(date,note) VALUES(?,?)", ("2026-12-03", "National Day holiday"))
    db.x("INSERT INTO domain_rules(kind,domain,target_type,target_id,note,created_at) VALUES(?,?,?,?,?,?)",
         ("allow", "khanacademy.org", "group", str(groups["Children"]), "Schoolwork", now))
    db.x("INSERT INTO domain_rules(kind,domain,target_type,target_id,note,created_at) VALUES(?,?,?,?,?,?)",
         ("deny", "poki.com", "group", str(groups["Children"]), "Browser games", now))
    # history: 30 days hourly + daily, last 6 hours minute samples
    zone = ZoneInfo(tz)
    rnd = random.Random(7)
    hourly, daily = [], {}
    h0 = int(now // 3600) * 3600
    for i in range(30 * 24, 0, -1):
        ts = h0 - i * 3600
        lh = dt.datetime.fromtimestamp(ts, zone).hour
        f = 0.12 + 0.88 * max(0, math.sin((lh - 7) / 16 * math.pi))
        for name, *_r in DEVICES:
            rate = [d for d in DEVICES if d[0] == name][0][7]
            dn = int(rate * 1e6 / 8 * 3600 * f * rnd.uniform(0.02, 0.12))
            up = int(dn * rnd.uniform(0.05, 0.15))
            hourly.append((ts, ids[name], up, dn))
            day = dt.datetime.fromtimestamp(ts, zone).date().isoformat()
            a = daily.setdefault((day, ids[name]), [0, 0])
            a[0] += up; a[1] += dn
    db.many("INSERT INTO traffic_hourly(ts,device_id,up,down) VALUES(?,?,?,?)", hourly)
    db.many("INSERT INTO traffic_daily(day,device_id,up,down) VALUES(?,?,?,?)", [(k[0], k[1], v[0], v[1]) for k, v in daily.items()])
    m0 = int(now // 60) * 60
    samples = []
    for i in range(6 * 60, 0, -1):
        for name, *_r in DEVICES:
            rate = [d for d in DEVICES if d[0] == name][0][7]
            dn = int(rate * 1e6 / 8 * 60 * rnd.uniform(0.01, 0.09))
            samples.append((m0 - i * 60, ids[name], int(dn * 0.1), dn))
    db.many("INSERT INTO traffic_samples(ts,device_id,up,down) VALUES(?,?,?,?)", samples)
    ev = [(now - 86400 * 2, "info", "wan", "Internet connection restored", None),
          (now - 86400 * 2 - 140, "critical", "wan", "Internet connection lost", None),
          (now - 5400, "warning", "device", "New device joined: Galaxy-A15 (192.168.1.131). It uses a private (randomized) MAC address.", ids["Galaxy-A15"]),
          (now - 3000, "info", "policy", "Omar's PS5: TikTok, Roblox blocked by 'No gaming on school nights'", ids["Omar's PS5"]),
          (now - 600, "info", "policy", "Lina's phone: internet blocked (Paused: Dinner time)", ids["Lina's phone"]),
          (now - 7200, "warning", "system", "Pi temperature is 71.2 C during the nightly backup", None),
          (now - 86400, "info", "system", "Nightly backup saved (412 KB)", None)]
    for ts, lvl, cat, msg, did in ev:
        db.x("INSERT INTO events(ts,level,category,message,device_id) VALUES(?,?,?,?,?)", (ts, lvl, cat, msg, did))
    for i, (act, tgt) in enumerate([("login", "admin"), ("policy.create", "Kids bedtime"), ("override.pause", "Lina's phone"),
                                    ("device.update", "Omar's PS5"), ("schedule.update", "Homework time")]):
        db.x("INSERT INTO audit_log(ts,username,ip,action,target,result) VALUES(?,?,?,?,?,?)",
             (now - (5 - i) * 1300, "admin", "192.168.1.20", act, tgt, "ok"))
    db.set_setting("demo_seeded", True)
