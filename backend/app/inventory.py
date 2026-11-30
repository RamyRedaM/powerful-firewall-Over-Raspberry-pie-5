"""Device discovery helpers: DHCP leases, vendor lookup, type guessing."""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

OUI_FILES = [Path("/usr/share/ieee-data/oui.txt"), Path("/usr/share/misc/oui.txt")]

TYPE_HINTS = [
    ("phone", r"iphone|android|galaxy|pixel|redmi|oneplus|huawei|honor|oppo|vivo|phone"),
    ("tablet", r"ipad|tab|kindle|fire-?hd"),
    ("tv", r"tv|bravia|roku|chromecast|fire-?stick|appletv|webos|tizen|shield"),
    ("console", r"playstation|ps[345]|xbox|switch|nintendo|steamdeck"),
    ("laptop", r"macbook|laptop|thinkpad|notebook|surface|desktop|pc-|-pc|imac|win"),
    ("iot", r"esp|tasmota|shelly|tuya|camera|cam-|ring|nest|echo|alexa|sonos|hue|printer|plug|vacuum"),
]


def parse_leases(path: Path) -> list[dict]:
    """dnsmasq lease file: '<expiry> <mac> <ip> <hostname|*> <client-id|*>'."""
    out = []
    try:
        text = path.read_text()
    except OSError:
        return out
    for ln in text.splitlines():
        p = ln.split()
        if len(p) < 4 or ":" in p[2]:
            continue
        out.append({"expiry": int(p[0]) if p[0].isdigit() else 0, "mac": p[1].lower(), "ip": p[2],
                    "hostname": "" if p[3] == "*" else p[3][:63]})
    return out


def is_random_mac(mac: str) -> bool:
    """Locally administered bit set: phones use these for private Wi-Fi addresses."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


@lru_cache(maxsize=1)
def _oui_table() -> dict[str, str]:
    table: dict[str, str] = {}
    for f in OUI_FILES:
        if f.exists():
            for ln in f.read_text(errors="ignore").splitlines():
                if "(hex)" in ln:
                    pre, _, vendor = ln.partition("(hex)")
                    table[pre.strip().replace("-", ":").lower()] = vendor.strip()[:60]
            break
    return table


def vendor(mac: str) -> str:
    if is_random_mac(mac):
        return "Private (randomized) address"
    return _oui_table().get(mac[:8].lower(), "")


def guess_type(hostname: str, vendor_name: str = "") -> str:
    s = f"{hostname} {vendor_name}".lower()
    for typ, rx in TYPE_HINTS:
        if re.search(rx, s):
            return typ
    return "unknown"


def friendly_name(hostname: str, vendor_name: str, mac: str) -> str:
    if hostname:
        return hostname.replace("-", " ").replace("_", " ")[:40]
    if vendor_name and "randomized" not in vendor_name:
        return f"{vendor_name.split()[0]} device {mac[-5:]}"
    return f"Unknown device {mac[-5:]}"
