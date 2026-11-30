"""Runtime configuration, read from /etc/family-firewall/firewall.env."""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # repository / install root


def _load_env(path: Path) -> dict:
    env: dict[str, str] = {}
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


@dataclass
class Settings:
    demo: bool = False
    mode: str = "single"
    lan_if: str = "eth0"
    wan_if: str = "eth1"
    pi_ip: str = "192.168.1.53"
    lan_cidr: str = "192.168.1.0/24"
    upstream_gw: str = "192.168.1.1"
    dhcp_start: str = "192.168.1.100"
    dhcp_end: str = "192.168.1.220"
    tz: str = "Asia/Dubai"
    fail_mode: str = "closed"
    mgmt_access: str = "lan"
    https: bool = True
    adguard_url: str = "http://127.0.0.1:3000"
    adguard_user: str = "ffadmin"
    adguard_pass: str = ""
    db_path: Path = Path("/var/lib/family-firewall/ff.db")
    backup_dir: Path = Path("/var/lib/family-firewall/backups")
    leases_file: Path = Path("/var/lib/misc/dnsmasq.leases")
    policyd_sock: Path = Path("/run/family-firewall/policyd.sock")
    frontend_dir: Path = ROOT / "frontend"
    migrations_dir: Path = ROOT / "migrations"
    app_catalog: Path = ROOT / "backend" / "app" / "app_profiles.json"
    extra: dict = field(default_factory=dict)

    @property
    def lan(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.lan_cidr, strict=False)


def load() -> Settings:
    cfg_path = Path(os.environ.get("FF_CONFIG", "/etc/family-firewall/firewall.env"))
    env = _load_env(cfg_path)
    env.update({k: v for k, v in os.environ.items() if k.startswith("FF_")})
    flag = lambda k, d="0": env.get(k, d).lower() in ("1", "true", "yes")  # noqa: E731
    s = Settings(
        demo=flag("FF_DEMO"),
        mode=env.get("FF_MODE", "single"),
        lan_if=env.get("FF_LAN_IF", "eth0"),
        wan_if=env.get("FF_WAN_IF", "eth1"),
        pi_ip=env.get("FF_PI_IP", "192.168.1.53"),
        lan_cidr=env.get("FF_LAN_CIDR", "192.168.1.0/24"),
        upstream_gw=env.get("FF_UPSTREAM_GW", "192.168.1.1"),
        dhcp_start=env.get("FF_DHCP_START", "192.168.1.100"),
        dhcp_end=env.get("FF_DHCP_END", "192.168.1.220"),
        tz=env.get("FF_TZ", "Asia/Dubai"),
        fail_mode=env.get("FF_FAIL_MODE", "closed"),
        mgmt_access=env.get("FF_MGMT_ACCESS", "lan"),
        https=flag("FF_HTTPS", "1"),
        adguard_url=env.get("FF_ADGUARD_URL", "http://127.0.0.1:3000"),
        adguard_user=env.get("FF_ADGUARD_USER", "ffadmin"),
        adguard_pass=env.get("FF_ADGUARD_PASS", ""),
        extra=env,
    )
    if "FF_DB" in env:
        s.db_path = Path(env["FF_DB"])
    if "FF_BACKUP_DIR" in env:
        s.backup_dir = Path(env["FF_BACKUP_DIR"])
    if "FF_LEASES" in env:
        s.leases_file = Path(env["FF_LEASES"])
    if "FF_POLICYD_SOCK" in env:
        s.policyd_sock = Path(env["FF_POLICYD_SOCK"])
    return s
