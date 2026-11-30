"""Background engine: discovery, traffic accounting, policy reconciliation, health.

All loops are level-triggered and idempotent: each tick re-derives the
desired state from the database and the clock, and pushes it only if it
changed. Restarting the service (or the Pi) therefore always converges.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import logging
import socket
import subprocess
import threading
import time
import uuid
from collections import deque
from zoneinfo import ZoneInfo

from . import inventory, policy, sysinfo
from .config import Settings
from .db import DB
from .integrations import AdGuardClient, AdGuardError, PolicydClient, PolicydError

log = logging.getLogger("ff.runtime")

TICK_TRAFFIC = 10
TICK_RECONCILE = 15
TICK_DISCOVERY = 30
TICK_HEALTH = 30
CLOCK_FLOOR = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
DEFAULT_RETENTION = {"samples_days": 14, "hourly_days": 90, "daily_days": 400, "events_days": 180, "audit_days": 365}
MANAGED_SUFFIX = " [ff]"


def h(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


class Runtime:
    def __init__(self, cfg: Settings, db: DB, policyd=None, adguard=None, sys_snapshot=None):
        self.cfg, self.db = cfg, db
        self.policyd = policyd or PolicydClient(cfg.policyd_sock)
        self.adguard = adguard or AdGuardClient(cfg.adguard_url, cfg.adguard_user, cfg.adguard_pass)
        self.sys_snapshot = sys_snapshot or sysinfo.snapshot
        self.stop = threading.Event()
        self.lock = threading.RLock()
        self.live: deque = deque(maxlen=360)             # (ts, up_bps, down_bps) every 10 s = 1 hour
        self.rates: dict[str, dict] = {}                  # device_id -> {up_bps, down_bps}
        self.effective: dict[str, dict] = {}
        self.next_change: dict[str, dict | None] = {}
        self.health: dict = {"scheduler": {}, "policyd": {}, "adguard": {}, "wan": {}, "dns": {}, "dhcp": {},
                             "system": {}, "ipv6": {}}
        self.wan_history: deque = deque(maxlen=2880)      # 24 h at 30 s
        self._prev_counters: dict[str, int] = {}
        self._prev_counter_ts: float | None = None
        self._minute: dict[str, list[int]] = {}
        self._minute_ts = int(time.time() // 60) * 60
        self._fw_hash = self._ag_hash = self._res_hash = None
        self._ag_synced_at = 0.0
        self._last_internet: dict[str, str] = {}
        self._services: list[dict] = []
        self._services_at = 0.0
        self._event_last: dict[str, float] = {}
        self._threads: list[threading.Thread] = []
        self.profiles = {p["id"]: p for p in self.app_profiles()}

    # ------------------------------------------------------------ helpers
    def now(self) -> dt.datetime:
        return dt.datetime.now(dt.timezone.utc)

    def event_once(self, key: str, every: float, level: str, cat: str, msg: str, device_id=None, data=None):
        t = time.time()
        if t - self._event_last.get(key, 0) >= every:
            self._event_last[key] = t
            self.db.event(level, cat, msg, device_id, data)

    def app_profiles(self) -> list[dict]:
        rows = self.db.q("SELECT * FROM app_profiles ORDER BY name")
        for r in rows:
            for k in ("adguard_services", "domains", "ports"):
                r[k] = json.loads(r[k])
        return rows

    def services_catalog(self, force=False) -> list[dict]:
        if force or not self._services or time.time() - self._services_at > 3600:
            try:
                data = self.adguard.services()
                self._services = [{"id": s["id"], "name": s.get("name", s["id"]), "group": s.get("group_id", "")}
                                  for s in data.get("blocked_services", [])]
                self._services_at = time.time()
            except AdGuardError as exc:
                self.health["adguard"].update(ok=False, error=str(exc))
        return self._services

    def device_by_ip(self) -> dict[str, dict]:
        return {d["ip"]: d for d in self.db.q("SELECT * FROM devices WHERE ip IS NOT NULL")}

    # ------------------------------------------------------------ enforcement expansion
    def expand(self, eff: dict) -> dict:
        """Translate an effective policy into concrete DNS services, domains and ports."""
        avail = {s["id"]: s for s in self.services_catalog()}
        services, domains, ports, unavailable = set(), set(), [], set()
        parental = False
        safebrowsing = bool(self.db.get_setting("malware_protection", True))
        apps = set(eff["apps"])
        for cat in eff["categories"]:
            if cat.startswith("custom:"):
                cc = self.db.one("SELECT domains FROM custom_categories WHERE id=?", (cat.split(":", 1)[1],))
                if cc:
                    domains |= set(json.loads(cc["domains"]))
                continue
            c = policy.CATEGORIES.get(cat)
            if not c:
                continue
            apps |= set(c["apps"])
            services |= {sid for sid, s in avail.items() if s["group"] in c["groups"]}
            parental |= "parental" in c["features"]
            safebrowsing |= "safebrowsing" in c["features"]
        for a in apps:
            p = self.profiles.get(a)
            if not p:
                continue
            for sid in p["adguard_services"]:
                (services if (sid in avail or not avail) else unavailable).add(sid)
            domains |= set(p["domains"])
            if p["ports"]:
                ports.append({"tag": a[:32], "rules": p["ports"]})
        return {"services": sorted(services), "domains": sorted(domains), "ports": ports, "parental": parental,
                "safebrowsing": safebrowsing, "safe_search": eff["safe_search"], "unavailable": sorted(unavailable)}

    # ------------------------------------------------------------ reconcile
    def reconcile(self, force=False) -> dict:
        t0 = time.monotonic()
        now = self.now()
        hs = self.health["scheduler"]
        if now < CLOCK_FLOOR:
            hs.update(ok=False, error="System clock is not set; keeping the last applied policy")
            self.event_once("clock", 3600, "critical", "scheduler",
                            "Clock is not synchronised. Schedules are frozen at the last applied state.")
            return {"ok": False}
        ctx = policy.load_ctx(self.db, self.cfg.tz)
        eff_all, fw = {}, {"blocked": [], "protected": [], "port_blocks": [], "accounting": [],
                           "lockdown": ctx.emergency}
        lan = self.cfg.lan
        for d in ctx.devices:
            e = policy.evaluate(ctx, d, now)
            e["enforce"] = self.expand(e)
            eff_all[d["id"]] = e
            ip_ok = d.get("ip") and ipaddress.IPv4Address(d["ip"]) in lan and d["ip"] != self.cfg.pi_ip
            ip = d["ip"] if ip_ok else None
            if d["protected"]:
                fw["protected"].append({k: v for k, v in (("mac", d["mac"]), ("ip", ip)) if v})
            elif e["internet"] == "blocked":
                fw["blocked"].append({k: v for k, v in (("mac", d["mac"]), ("ip", ip)) if v})
            elif ip and e["enforce"]["ports"]:
                for pb in e["enforce"]["ports"]:
                    fw["port_blocks"].append({"ip": ip, **pb})
            if ip:
                fw["accounting"].append({"ip": ip})
            # transition events
            prev = self._last_internet.get(d["id"])
            if prev and prev != e["internet"]:
                self.db.event("info", "policy", f"{d['name'] or d['mac']}: internet {e['internet']} ({e['reason']})", d["id"])
            self._last_internet[d["id"]] = e["internet"]
        with self.lock:
            self.effective = eff_all
        # ---- firewall ----
        fh = h(fw)
        if force or fh != self._fw_hash:
            try:
                r = self.policyd.apply(fw)
                if r.get("ok"):
                    self._fw_hash = fh
                    self.health["policyd"] = {"ok": True, "last_apply": time.time(), "duration_ms": r.get("duration_ms")}
                else:
                    self.health["policyd"] = {"ok": False, "error": r.get("error"), "last_fail": time.time()}
                    self.event_once("fw_apply", 300, "critical", "firewall", f"Firewall policy apply failed: {r.get('error')}")
            except PolicydError as exc:
                self.health["policyd"] = {"ok": False, "error": str(exc), "last_fail": time.time()}
                self.event_once("fw_down", 300, "critical", "firewall", str(exc))
        # ---- DNS filtering (AdGuard Home) ----
        self.sync_adguard(ctx.devices, eff_all, force=force)
        # ---- DHCP reservations ----
        direct_ok = self.cfg.mode == "single"
        hosts = [{"mac": d["mac"], "ip": d.get("reserved_ip"), "name": _dns_name(d),
                  "direct": bool(direct_ok and d.get("direct"))}
                 for d in ctx.devices if d.get("mac") and (d.get("reserved_ip") or (direct_ok and d.get("direct")))]
        rh = h(hosts)
        if force or rh != self._res_hash:
            try:
                r = self.policyd.set_reservations(hosts)
                if r.get("ok"):
                    self._res_hash = rh
                else:
                    self.event_once("res", 600, "warning", "dhcp", f"DHCP reservations not saved: {r.get('error')}")
            except PolicydError:
                pass
        ms = int((time.monotonic() - t0) * 1000)
        hs.update(ok=self.health["policyd"].get("ok", False), last_run=time.time(), duration_ms=ms, error=None,
                  devices=len(ctx.devices), blocked=len(fw["blocked"]))
        return {"ok": True, "duration_ms": ms}

    def compute_next_changes(self):
        ctx = policy.load_ctx(self.db, self.cfg.tz)
        now = self.now()
        nc = {d["id"]: policy.next_transition(ctx, d, now) for d in ctx.devices}
        with self.lock:
            self.next_change = nc

    def sync_adguard(self, devices, eff_all, force=False):
        desired_clients, rules = {}, ["! Managed by Family Firewall. Edit rules in the Family Firewall dashboard."]
        deny_map: dict[str, set] = {}
        allow_map: dict[str, set] = {}
        drules = self.db.q("SELECT * FROM domain_rules")
        for d in devices:
            if not d.get("ip"):
                continue
            e = eff_all[d["id"]]["enforce"]
            name = (d["name"] or d["mac"] or d["id"])[:40] + f" ({d['id'][:6]})" + MANAGED_SUFFIX
            restricted = not d["protected"]
            desired_clients[name] = {
                "name": name, "ids": [d["ip"]], "use_global_settings": False, "filtering_enabled": True,
                "parental_enabled": restricted and e["parental"], "safebrowsing_enabled": e["safebrowsing"],
                "safe_search": {"enabled": restricted and e["safe_search"], "bing": True, "duckduckgo": True,
                                "ecosia": True, "google": True, "pixabay": True, "yandex": True,
                                "youtube": True},
                "use_global_blocked_services": False,
                "blocked_services": e["services"] if restricted else [],
                "blocked_services_schedule": {"time_zone": "Local"},
                "upstreams": [], "tags": [], "ignore_querylog": not d["log_dns"], "ignore_statistics": False,
            }
            if restricted:
                for dom in e["domains"]:
                    deny_map.setdefault(dom, set()).add(d["ip"])
            for r in drules:
                applies = (r["target_type"] == "device" and r["target_id"] == d["id"]) or \
                          (r["target_type"] == "group" and str(r["target_id"]) == str(d.get("group_id")))
                if applies:
                    (allow_map if r["kind"] == "allow" else deny_map).setdefault(r["domain"], set()).add(d["ip"])
        for r in drules:
            if r["target_type"] == "all":
                rules.append(f"@@||{r['domain']}^$important" if r["kind"] == "allow" else f"||{r['domain']}^")
        for dom, ips in sorted(deny_map.items()):
            rules.append(f"||{dom}^$client={'|'.join(sorted(ips))}")
        for dom, ips in sorted(allow_map.items()):
            rules.append(f"@@||{dom}^$client={'|'.join(sorted(ips))},important")
        for dom in self.db.get_setting("emergency_allowlist", []):
            rules.append(f"@@||{dom}^$important")
        desired = {"clients": desired_clients, "rules": rules}
        dh = h(desired)
        if not force and dh == self._ag_hash and time.time() - self._ag_synced_at < 600:
            return
        try:
            existing = {c["name"]: c for c in (self.adguard.clients().get("clients") or [])}
            for name, c in desired_clients.items():
                if name in existing:
                    self.adguard.update_client(name, c)
                else:
                    self.adguard.add_client(c)
            for name in existing:
                if name.endswith(MANAGED_SUFFIX) and name not in desired_clients:
                    self.adguard.delete_client(name)
            self.adguard.set_rules(rules)
            self._ag_hash, self._ag_synced_at = dh, time.time()
            self.health["adguard"] = {"ok": True, "last_sync": time.time(), "clients": len(desired_clients),
                                      "rules": len(rules) - 1}
        except AdGuardError as exc:
            self.health["adguard"] = {"ok": False, "error": str(exc), "last_fail": time.time()}
            self.event_once("ag_sync", 600, "critical", "dns", f"DNS filter sync failed: {exc}")

    # ------------------------------------------------------------ discovery
    def discover(self):
        leases = inventory.parse_leases(self.cfg.leases_file)
        neigh = sysinfo.neighbors(self.cfg.lan_if)
        now = time.time()
        seen: dict[str, dict] = {}
        for l in leases:
            seen[l["mac"]] = {"ip": l["ip"], "hostname": l["hostname"], "src": "dhcp"}
        online_macs, v6 = set(), {}
        for n in neigh:
            mac = (n.get("lladdr") or "").lower()
            dst = n.get("dst", "")
            if not mac:
                continue
            state = set(n.get("state") or [])
            if ":" in dst:
                if not dst.startswith("fe80"):
                    v6[mac] = dst
                continue
            if state & {"REACHABLE", "DELAY", "PROBE", "STALE"}:
                if "STALE" not in state:
                    online_macs.add(mac)
                seen.setdefault(mac, {"ip": dst, "hostname": "", "src": "arp"})
                seen[mac].setdefault("ip", dst)
        for mac, info in seen.items():
            ip = info.get("ip")
            if ip in (self.cfg.pi_ip, self.cfg.upstream_gw):
                continue
            self.upsert_device(mac, ip, info.get("hostname", ""), now, mac in online_macs, v6.get(mac, ""))
        # offline marking: no neighbour reachability and no traffic for 5 minutes
        self.db.x("UPDATE devices SET online=0 WHERE online=1 AND COALESCE(last_active,0) < ? AND COALESCE(last_seen,0) < ?",
                  (now - 300, now - 300))

    def upsert_device(self, mac, ip, hostname, now, online, ipv6=""):
        d = self.db.one("SELECT * FROM devices WHERE mac=?", (mac,))
        if ip:
            clash = self.db.one("SELECT id,name,mac FROM devices WHERE ip=? AND mac<>?", (ip, mac))
            if clash:
                self.db.x("UPDATE devices SET ip=NULL WHERE id=?", (clash["id"],))
                self.event_once(f"clash:{ip}", 3600, "warning", "device",
                                f"Address {ip} moved from {clash['name'] or clash['mac']} to {mac}. Check device identities.",
                                clash["id"])
        if not d:
            vend = inventory.vendor(mac)
            did = str(uuid.uuid4())
            name = inventory.friendly_name(hostname, vend, mac)
            self.db.x("""INSERT INTO devices(id,name,hostname,mac,ip,ipv6,vendor,type,first_seen,last_seen,online,approved)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,0)""",
                      (did, name, hostname, mac, ip, ipv6, vend, inventory.guess_type(hostname, vend), now, now, int(online)))
            warn = " It uses a private (randomized) MAC address." if inventory.is_random_mac(mac) else ""
            self.db.event("warning", "device", f"New device joined: {name} ({ip or mac}).{warn}", did,
                          {"mac": mac, "ip": ip, "hostname": hostname})
            d = {"id": did}
        else:
            sets = ["last_seen=?"]
            args: list = [now]
            if ip and ip != d["ip"]:
                sets.append("ip=?"); args.append(ip)
            if hostname and hostname != d["hostname"]:
                sets.append("hostname=?"); args.append(hostname)
            if ipv6:
                sets.append("ipv6=?"); args.append(ipv6)
            if online:
                sets.append("online=1")
            args.append(d["id"])
            self.db.x(f"UPDATE devices SET {', '.join(sets)} WHERE id=?", args)
        for kind, val in (("ip", ip), ("hostname", hostname), ("ipv6", ipv6)):
            if val:
                self.db.x("""INSERT INTO device_identifiers(device_id,kind,value,first_seen,last_seen) VALUES(?,?,?,?,?)
                             ON CONFLICT(device_id,kind,value) DO UPDATE SET last_seen=excluded.last_seen""",
                          (d["id"], kind, val, now, now))

    # ------------------------------------------------------------ traffic
    def collect_traffic(self):
        try:
            r = self.policyd.counters()
        except PolicydError:
            return
        if not r.get("ok"):
            return
        counters, ts = r["counters"], r.get("ts", time.time())
        elapsed = ts - self._prev_counter_ts if self._prev_counter_ts else None
        by_ip = self.device_by_ip()
        tot_up = tot_dn = 0
        rates: dict[str, dict] = {}
        active: list[str] = []
        for key, val in counters.items():
            if not key.startswith(("up ", "dn ")):
                continue
            prev = self._prev_counters.get(key)
            self._prev_counters[key] = val
            if prev is None or elapsed is None:
                continue
            delta = val - prev if val >= prev else val   # counter reset -> count what is there
            ip = key[3:]
            d = by_ip.get(ip)
            if not d or delta <= 0:
                continue
            slot = self._minute.setdefault(d["id"], [0, 0])
            rt = rates.setdefault(d["id"], {"up_bps": 0, "down_bps": 0})
            if key.startswith("up "):
                slot[0] += delta; tot_up += delta; rt["up_bps"] = delta * 8 / elapsed
            else:
                slot[1] += delta; tot_dn += delta; rt["down_bps"] = delta * 8 / elapsed
            if delta > 2048:
                active.append(d["id"])
        self._prev_counter_ts = ts
        if elapsed:
            with self.lock:
                self.live.append((ts, tot_up * 8 / elapsed, tot_dn * 8 / elapsed))
                self.rates = rates
        if active:
            now = time.time()
            for did in set(active):
                self.db.x("UPDATE devices SET last_active=?, last_seen=?, online=1 WHERE id=?", (now, now, did))
        self.flush_minute()

    def flush_minute(self, force=False):
        cur = int(time.time() // 60) * 60
        if not force and cur == self._minute_ts:
            return
        rows = [(self._minute_ts, did, v[0], v[1]) for did, v in self._minute.items() if v[0] or v[1]]
        if rows:
            self.db.many("""INSERT INTO traffic_samples(ts,device_id,up,down) VALUES(?,?,?,?)
                            ON CONFLICT(device_id,ts) DO UPDATE SET up=up+excluded.up, down=down+excluded.down""", rows)
        self._minute, self._minute_ts = {}, cur

    def rollup(self):
        since = int(time.time() // 3600) * 3600 - 3 * 3600
        self.db.x("""INSERT INTO traffic_hourly(ts,device_id,up,down)
                     SELECT (ts/3600)*3600, device_id, SUM(up), SUM(down) FROM traffic_samples WHERE ts>=?
                     GROUP BY (ts/3600)*3600, device_id
                     ON CONFLICT(device_id,ts) DO UPDATE SET up=excluded.up, down=excluded.down""", (since,))
        zone = ZoneInfo(self.cfg.tz)
        start_local = (dt.datetime.now(zone) - dt.timedelta(days=2)).replace(hour=0, minute=0, second=0, microsecond=0)
        rows = self.db.q("SELECT ts,device_id,up,down FROM traffic_hourly WHERE ts>=?", (int(start_local.timestamp()),))
        agg: dict[tuple, list[int]] = {}
        for r in rows:
            day = dt.datetime.fromtimestamp(r["ts"], zone).date().isoformat()
            a = agg.setdefault((day, r["device_id"]), [0, 0])
            a[0] += r["up"]; a[1] += r["down"]
        if agg:
            self.db.many("""INSERT INTO traffic_daily(day,device_id,up,down) VALUES(?,?,?,?)
                            ON CONFLICT(device_id,day) DO UPDATE SET up=excluded.up, down=excluded.down""",
                         [(k[0], k[1], v[0], v[1]) for k, v in agg.items()])

    def retention(self):
        r = {**DEFAULT_RETENTION, **(self.db.get_setting("retention", {}) or {})}
        now = time.time()
        self.db.x("DELETE FROM traffic_samples WHERE ts < ?", (now - r["samples_days"] * 86400,))
        self.db.x("DELETE FROM traffic_hourly WHERE ts < ?", (now - r["hourly_days"] * 86400,))
        cutoff = (dt.date.today() - dt.timedelta(days=r["daily_days"])).isoformat()
        self.db.x("DELETE FROM traffic_daily WHERE day < ?", (cutoff,))
        self.db.x("DELETE FROM events WHERE ts < ?", (now - r["events_days"] * 86400,))
        self.db.x("DELETE FROM audit_log WHERE ts < ?", (now - r["audit_days"] * 86400,))
        self.db.x("DELETE FROM sessions WHERE expires_at < ?", (now,))
        self.db.x("UPDATE overrides SET cancelled=1 WHERE cancelled=0 AND ends_at < ?", (now - 7 * 86400,))

    # ------------------------------------------------------------ health
    def check_health(self):
        snap = self.sys_snapshot()
        self.health["system"] = snap
        up = _tcp_ok("1.1.1.1", 443) or _tcp_ok("8.8.8.8", 53) or _tcp_ok("9.9.9.9", 443)
        prev = self.health["wan"].get("up")
        self.wan_history.append((time.time(), up))
        avail = 100 * sum(1 for _, u in self.wan_history if u) / len(self.wan_history)
        since = self.health["wan"].get("since", time.time()) if prev == up else time.time()
        self.health["wan"] = {"up": up, "availability_24h": round(avail, 2), "since": since, "checked": time.time()}
        if prev is not None and prev != up:
            self.db.event("info" if up else "critical", "wan", "Internet connection restored" if up else "Internet connection lost")
        # DNS
        t0 = time.monotonic()
        try:
            st = self.adguard.status()
            self.health["dns"] = {"ok": bool(st.get("running", True)), "protection": st.get("protection_enabled"),
                                  "version": st.get("version"), "api_ms": int((time.monotonic() - t0) * 1000)}
        except AdGuardError as exc:
            self.health["dns"] = {"ok": False, "error": str(exc)}
            self.event_once("dns_down", 900, "critical", "dns", "DNS filter (AdGuard Home) is not responding")
        # DHCP
        self.health["dhcp"] = {"ok": _unit_active("dnsmasq.service")}
        if self.health["dhcp"]["ok"] is False:
            self.event_once("dhcp_down", 900, "critical", "dhcp", "DHCP service (dnsmasq) is not running")
        # resources
        if snap["disk"]["percent"] > 90:
            self.event_once("disk", 21600, "warning", "system", f"SSD is {snap['disk']['percent']}% full")
        if snap["temp_c"] and snap["temp_c"] > 80:
            self.event_once("temp", 1800, "warning", "system", f"Pi temperature is {snap['temp_c']} C")
        if any("now" in f for f in snap["throttled"].get("flags", [])):
            self.event_once("throttle", 3600, "warning", "system", "Pi is throttling: " + ", ".join(snap["throttled"]["flags"]))
        # IPv6 bypass check (single-port mode cannot stop router advertisements)
        v6 = sysinfo.global_ipv6(self.cfg.lan_if)
        self.health["ipv6"] = {"lan_global_ipv6": v6, "bypass_risk": bool(v6) and self.cfg.mode == "single"}
        if self.health["ipv6"]["bypass_risk"]:
            self.event_once("ipv6", 21600, "warning", "security",
                            "IPv6 is active on your LAN. Devices may reach the internet over IPv6 without passing the "
                            "firewall. Turn off IPv6 on the ISP router (see docs/network-topology.md).")

    # ------------------------------------------------------------ loops
    def _loop(self, name, every, fn):
        while not self.stop.is_set():
            t0 = time.monotonic()
            try:
                fn()
            except Exception:  # keep looping; report in health + log
                log.exception("%s loop failed", name)
                self.health.setdefault("loops", {})[name] = {"error_at": time.time()}
                self.event_once(f"loop:{name}", 900, "critical", "scheduler", f"Background task '{name}' failed; retrying")
            late = time.monotonic() - t0 - every
            if late > 5:
                self.event_once(f"late:{name}", 3600, "warning", "scheduler", f"Task '{name}' ran {late:.0f}s late")
            self.stop.wait(max(1.0, every - (time.monotonic() - t0)))

    def start(self):
        jobs = [("reconcile", TICK_RECONCILE, self.reconcile), ("traffic", TICK_TRAFFIC, self.collect_traffic),
                ("discovery", TICK_DISCOVERY, self.discover), ("health", TICK_HEALTH, self.check_health),
                ("next-changes", 60, self.compute_next_changes), ("rollup", 300, self.rollup),
                ("retention", 6 * 3600, self.retention)]
        self.reconcile(force=True)
        for name, every, fn in jobs:
            t = threading.Thread(target=self._loop, args=(name, every, fn), name=f"ff-{name}", daemon=True)
            t.start()
            self._threads.append(t)

    def shutdown(self):
        self.stop.set()
        try:
            self.flush_minute(force=True)
        except Exception:
            pass


def _dns_name(d: dict) -> str:
    import re
    s = re.sub(r"[^A-Za-z0-9-]+", "-", (d.get("name") or "")).strip("-")[:40]
    return s if s and s[0].isalnum() else ""


def _tcp_ok(host: str, port: int, timeout=2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _unit_active(unit: str):
    try:
        r = subprocess.run(["/usr/bin/systemctl", "is-active", unit], capture_output=True, text=True, timeout=3)
        return r.stdout.strip() == "active"
    except Exception:
        return None
