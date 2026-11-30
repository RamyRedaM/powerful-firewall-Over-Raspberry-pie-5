#!/usr/bin/env python3
"""ff-policyd: the only privileged component of the Family Firewall.

It listens on a Unix socket (/run/family-firewall/policyd.sock) that only
the `ffweb` group can open, and accepts a tiny fixed set of JSON commands:

  ping                     -> liveness
  apply      {state}       -> validate, render, `nft -c`, apply atomically, keep last-good
  counters                 -> per-device byte counters (monotonic across re-applies)
  status                   -> current mode, last apply result, rule counters
  sets                     -> live contents of the blocked/protected sets
  rollback                 -> re-apply the last known-good ruleset
  set_reservations {hosts} -> write the dnsmasq DHCP reservation file and reload dnsmasq

There is no command that runs arbitrary programs. Executables are called by
absolute path with argument lists (never a shell), and every value that ends
up in a ruleset or config file is validated against strict patterns.

CLI:
  ff_policyd.py serve             run the daemon (systemd)
  ff_policyd.py render-test FILE  render a state JSON file to stdout
  ff_policyd.py recover [open|closed]  emergency: load a base ruleset without the web app
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import pwd
import grp
import re
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from nft_render import RenderError, norm_ip, norm_mac, parse_counters, render  # noqa: E402

CONFIG_FILE = Path(os.environ.get("FF_CONFIG", "/etc/family-firewall/firewall.env"))
STATE_DIR = Path(os.environ.get("FF_STATE_DIR", "/var/lib/family-firewall/policyd"))
SOCK_PATH = Path(os.environ.get("FF_POLICYD_SOCK", "/run/family-firewall/policyd.sock"))
DHCP_HOSTS = Path(os.environ.get("FF_DHCP_HOSTS", "/var/lib/family-firewall/dhcp-hosts"))
NFT = os.environ.get("FF_NFT_BIN", "/usr/sbin/nft")
SYSTEMCTL = "/usr/bin/systemctl"
WEB_GROUP = os.environ.get("FF_WEB_GROUP", "ffweb")
MAX_REQUEST = 2 * 1024 * 1024
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")

log = logging.getLogger("ff-policyd")


def load_env(path: Path) -> dict:
    env = {}
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def cfg_from_env(env: dict) -> dict:
    flag = lambda k, d="1": env.get(k, d) not in ("0", "false", "no", "")  # noqa: E731
    return {
        "mode": env.get("FF_MODE", "single"),
        "lan_if": env.get("FF_LAN_IF", "eth0"),
        "wan_if": env.get("FF_WAN_IF", "eth1"),
        "pi_ip": env.get("FF_PI_IP", "192.168.1.53"),
        "lan_cidr": env.get("FF_LAN_CIDR", "192.168.1.0/24"),
        "mgmt_access": env.get("FF_MGMT_ACCESS", "lan"),
        "force_dns": flag("FF_FORCE_DNS"),
        "block_dot": flag("FF_BLOCK_DOT"),
        "block_ipv6_forward": flag("FF_BLOCK_IPV6_FORWARD"),
        "fail_mode": env.get("FF_FAIL_MODE", "closed"),
    }


def run(argv: list[str], data: str | None = None, timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(argv, input=data, capture_output=True, text=True, timeout=timeout, check=False)


class Engine:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.carry: dict[str, int] = {}
        self.last_apply = {"ok": None, "ts": None, "error": None, "duration_ms": None}
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        self.desired_file = STATE_DIR / "desired.json"
        self.current_nft = STATE_DIR / "current.nft"
        self.good_nft = STATE_DIR / "last-good.nft"
        self.carry_file = STATE_DIR / "counters.json"
        try:
            self.carry = json.loads(self.carry_file.read_text())
        except Exception:
            self.carry = {}

    # ---- ruleset handling ----
    def _check_and_load(self, text: str) -> None:
        with tempfile.NamedTemporaryFile("w", dir=STATE_DIR, suffix=".nft", delete=False) as f:
            f.write(text)
            tmp = f.name
        try:
            chk = run([NFT, "-c", "-f", tmp])
            if chk.returncode != 0:
                raise RenderError("nft check failed: " + chk.stderr.strip()[:800])
            res = run([NFT, "-f", tmp])
            if res.returncode != 0:
                raise RenderError("nft apply failed: " + res.stderr.strip()[:800])
        finally:
            os.unlink(tmp)

    def _raw_counters(self) -> dict[str, dict]:
        res = run([NFT, "-j", "list", "table", "inet", "ff"])
        if res.returncode != 0:
            return {}
        try:
            return parse_counters(json.loads(res.stdout))
        except Exception:
            return {}

    def _bank_counters(self) -> None:
        """Re-applying the table resets counters; bank current values first."""
        for k, v in self._raw_counters().items():
            self.carry[k] = self.carry.get(k, 0) + v["bytes"]
        tmp = self.carry_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.carry))
        tmp.replace(self.carry_file)

    def apply(self, state: dict) -> dict:
        with self.lock:
            t0 = time.monotonic()
            try:
                text = render(self.cfg, state)
                self._bank_counters()
                self._check_and_load(text)
            except (RenderError, subprocess.SubprocessError, OSError) as exc:
                self.last_apply = {"ok": False, "ts": time.time(), "error": str(exc), "duration_ms": None}
                log.error("apply failed: %s", exc)
                return {"ok": False, "error": str(exc)}
            self.current_nft.write_text(text)
            self.good_nft.write_text(text)
            tmp = self.desired_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(state))
            tmp.replace(self.desired_file)
            ms = int((time.monotonic() - t0) * 1000)
            self.last_apply = {"ok": True, "ts": time.time(), "error": None, "duration_ms": ms}
            log.info("applied ruleset: %d blocked, %d accounted, %d ms",
                     len(state.get("blocked", [])), len(state.get("accounting", [])), ms)
            return {"ok": True, "duration_ms": ms}

    def rollback(self) -> dict:
        with self.lock:
            if not self.good_nft.exists():
                return {"ok": False, "error": "no known-good ruleset saved yet"}
            try:
                self._bank_counters()
                self._check_and_load(self.good_nft.read_text())
            except RenderError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True}

    def boot(self) -> None:
        """Restore the desired state after a reboot, honouring the fail mode."""
        state = None
        if self.desired_file.exists():
            try:
                state = json.loads(self.desired_file.read_text())
            except Exception as exc:
                log.error("desired.json unreadable: %s", exc)
        if state is not None:
            if self.apply(state)["ok"]:
                return
            log.error("could not restore saved policy; trying last-good")
            if self.rollback()["ok"]:
                return
        fallback = {"lockdown": self.cfg["fail_mode"] == "closed"}
        log.warning("loading fail-%s base ruleset", self.cfg["fail_mode"])
        res = self.apply(fallback)
        if not res["ok"]:
            log.critical("base ruleset failed too: %s", res.get("error"))

    def counters(self) -> dict:
        with self.lock:
            raw = self._raw_counters()
            out = {}
            for k in set(raw) | set(self.carry):
                out[k] = self.carry.get(k, 0) + raw.get(k, {}).get("bytes", 0)
            return {"ok": True, "ts": time.time(), "counters": out}

    def set_reservations(self, hosts: list) -> dict:
        lan = ipaddress.IPv4Network(self.cfg["lan_cidr"], strict=False)
        lines, seen_ip, seen_mac = [], set(), set()
        if len(hosts) > 1024:
            return {"ok": False, "error": "too many reservations"}
        try:
            for h in hosts:
                mac = norm_mac(h["mac"])
                ip = norm_ip(h["ip"], lan, self.cfg["pi_ip"]) if h.get("ip") else ""
                name = h.get("name") or ""
                if name and not HOSTNAME_RE.match(name):
                    raise RenderError(f"invalid hostname {name!r}")
                if not ip and not h.get("direct"):
                    raise RenderError(f"reservation for {mac} needs an address")
                if (ip and ip in seen_ip) or mac in seen_mac:
                    raise RenderError(f"duplicate reservation for {ip} / {mac}")
                if ip:
                    seen_ip.add(ip)
                seen_mac.add(mac)
                tag = "set:direct" if h.get("direct") else ""
                lines.append(",".join(x for x in (mac, tag, ip, name) if x))
        except (RenderError, KeyError) as exc:
            return {"ok": False, "error": str(exc)}
        DHCP_HOSTS.parent.mkdir(parents=True, exist_ok=True)
        tmp = DHCP_HOSTS.with_suffix(".tmp")
        tmp.write_text("# Managed by Family Firewall. Do not edit by hand.\n" + "\n".join(lines) + "\n")
        os.chmod(tmp, 0o644)
        tmp.replace(DHCP_HOSTS)
        if os.path.exists(SYSTEMCTL):
            run([SYSTEMCTL, "kill", "-s", "HUP", "dnsmasq.service"])
        return {"ok": True, "count": len(lines)}

    def sets(self) -> dict:
        """Live kernel set contents, used by the dashboard's "Verify" button."""
        out = {}
        for name in ("blocked_v4", "blocked_mac", "protected_v4", "protected_mac"):
            res = run([NFT, "-j", "list", "set", "inet", "ff", name])
            elems = []
            if res.returncode == 0:
                try:
                    for item in json.loads(res.stdout).get("nftables", []):
                        if "set" in item:
                            elems = [str(e) for e in item["set"].get("elem", [])]
                except ValueError:
                    pass
            out[name] = elems
        return {"ok": True, "sets": out}

    def status(self) -> dict:
        raw = self._raw_counters()
        rule_counters = {k: v for k, v in raw.items() if not k.startswith(("up ", "dn "))}
        return {
            "ok": True,
            "mode": self.cfg["mode"],
            "fail_mode": self.cfg["fail_mode"],
            "table_loaded": bool(raw) or run([NFT, "list", "table", "inet", "ff"]).returncode == 0,
            "last_apply": self.last_apply,
            "rule_counters": rule_counters,
        }


class Handler(socketserver.StreamRequestHandler):
    engine: Engine
    allowed_gid: int | None = None

    def _peer_ok(self) -> bool:
        creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, gid = struct.unpack("3i", creds)
        if uid == 0:
            return True
        if self.allowed_gid is None:
            return False
        try:
            groups = os.getgrouplist(pwd.getpwuid(uid).pw_name, gid)
        except KeyError:
            return False
        return self.allowed_gid in groups

    def handle(self):
        if not self._peer_ok():
            self._send({"ok": False, "error": "permission denied"})
            return
        line = self.rfile.readline(MAX_REQUEST + 1)
        if len(line) > MAX_REQUEST:
            self._send({"ok": False, "error": "request too large"})
            return
        try:
            req = json.loads(line)
            cmd = req.get("cmd")
        except Exception:
            self._send({"ok": False, "error": "bad json"})
            return
        e = self.engine
        try:
            if cmd == "ping":
                resp = {"ok": True, "pong": True}
            elif cmd == "apply":
                resp = e.apply(req.get("state") or {})
            elif cmd == "counters":
                resp = e.counters()
            elif cmd == "status":
                resp = e.status()
            elif cmd == "sets":
                resp = e.sets()
            elif cmd == "rollback":
                resp = e.rollback()
            elif cmd == "set_reservations":
                resp = e.set_reservations(req.get("hosts") or [])
            else:
                resp = {"ok": False, "error": "unknown command"}
        except Exception as exc:  # never crash the daemon on one bad request
            log.exception("command %s failed", cmd)
            resp = {"ok": False, "error": f"internal error: {type(exc).__name__}"}
        self._send(resp)

    def _send(self, obj):
        self.wfile.write((json.dumps(obj) + "\n").encode())


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve():
    cfg = cfg_from_env(load_env(CONFIG_FILE))
    engine = Engine(cfg)
    engine.boot()
    SOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    if SOCK_PATH.exists():
        SOCK_PATH.unlink()
    Handler.engine = engine
    try:
        Handler.allowed_gid = grp.getgrnam(WEB_GROUP).gr_gid
    except KeyError:
        Handler.allowed_gid = None
        log.warning("group %s not found; only root may connect", WEB_GROUP)
    srv = Server(str(SOCK_PATH), Handler)
    os.chmod(SOCK_PATH, 0o660)
    if Handler.allowed_gid is not None:
        os.chown(SOCK_PATH, 0, Handler.allowed_gid)
    log.info("ff-policyd listening on %s (mode=%s)", SOCK_PATH, cfg["mode"])
    srv.serve_forever()


def main(argv):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if len(argv) < 2 or argv[1] == "serve":
        serve()
    elif argv[1] == "render-test":
        cfg = cfg_from_env(load_env(CONFIG_FILE))
        state = json.loads(Path(argv[2]).read_text()) if len(argv) > 2 else {}
        sys.stdout.write(render(cfg, state))
    elif argv[1] == "recover":
        mode = argv[2] if len(argv) > 2 else "open"
        cfg = cfg_from_env(load_env(CONFIG_FILE))
        text = render(cfg, {"lockdown": mode == "closed"})
        res = run([NFT, "-f", "-"], data=text)
        print("recovery ruleset loaded" if res.returncode == 0 else res.stderr)
        return res.returncode
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
