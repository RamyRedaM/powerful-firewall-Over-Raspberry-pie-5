"""Render the complete nftables ruleset for the family firewall.

Pure functions only: no I/O, so the renderer can be unit tested and the
output checked with `nft -c` before anything touches the live kernel.

Every value that reaches the ruleset text is validated here a second time,
even though the policy daemon already validated it. Defence in depth.
"""
from __future__ import annotations

import ipaddress
import re

MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?$")
IFNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,15}$")
TAG_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
MGMT_TCP_PORTS = (22, 80, 443, 8443)
MAX_ITEMS = 2048


class RenderError(ValueError):
    pass


def norm_mac(mac: str) -> str:
    m = (mac or "").strip().lower().replace("-", ":")
    if not MAC_RE.match(m):
        raise RenderError(f"invalid MAC address: {mac!r}")
    return m


def norm_ip(ip: str, lan: ipaddress.IPv4Network, pi_ip: str | None = None) -> str:
    try:
        a = ipaddress.IPv4Address((ip or "").strip())
    except ValueError as exc:
        raise RenderError(f"invalid IPv4 address: {ip!r}") from exc
    if a not in lan:
        raise RenderError(f"{a} is outside the managed LAN {lan}")
    if pi_ip and str(a) == pi_ip:
        raise RenderError("the firewall's own address cannot be a policy target")
    return str(a)


def norm_ports(spec: str) -> str:
    s = str(spec).strip()
    if not PORT_RE.match(s):
        raise RenderError(f"invalid port or range: {spec!r}")
    parts = [int(p) for p in s.split("-")]
    if any(p < 1 or p > 65535 for p in parts) or (len(parts) == 2 and parts[0] > parts[1]):
        raise RenderError(f"port out of range: {spec!r}")
    return s


def validate_config(cfg: dict) -> dict:
    out = dict(cfg)
    mode = cfg.get("mode", "single")
    if mode not in ("single", "gateway"):
        raise RenderError("mode must be single or gateway")
    for k in ("lan_if",) + (("wan_if",) if mode == "gateway" else ()):
        if not IFNAME_RE.match(cfg.get(k, "")):
            raise RenderError(f"invalid interface name for {k}")
    if mode == "gateway" and cfg["lan_if"] == cfg["wan_if"]:
        raise RenderError("LAN and WAN interface must differ in gateway mode")
    lan = ipaddress.IPv4Network(cfg["lan_cidr"], strict=False)
    pi = ipaddress.IPv4Address(cfg["pi_ip"])
    if pi not in lan:
        raise RenderError("Pi IP must be inside the LAN subnet")
    if cfg.get("mgmt_access", "lan") not in ("lan", "admins"):
        raise RenderError("mgmt_access must be lan or admins")
    out["lan"] = lan
    out["mode"] = mode
    return out


def _set_block(name: str, typ: str, items: list[str]) -> str:
    if items:
        return f"  set {name} {{\n    type {typ};\n    elements = {{ {', '.join(sorted(set(items)))} }}\n  }}\n"
    return f"  set {name} {{\n    type {typ};\n  }}\n"


def render(cfg: dict, state: dict) -> str:
    """Return a full nft script. Applying it is one atomic transaction."""
    c = validate_config(cfg)
    lan: ipaddress.IPv4Network = c["lan"]
    pi = str(c["pi_ip"])
    LAN = c["lan_if"]
    WAN = c.get("wan_if")
    single = c["mode"] == "single"

    def items(key):
        v = state.get(key) or []
        if len(v) > MAX_ITEMS:
            raise RenderError(f"too many entries in {key}")
        return v

    prot_mac, prot_ip, blk_mac, blk_ip = [], [], [], []
    for d in items("protected"):
        if d.get("mac"):
            prot_mac.append(norm_mac(d["mac"]))
        if d.get("ip"):
            prot_ip.append(norm_ip(d["ip"], lan))
    for d in items("blocked"):
        mac = norm_mac(d["mac"]) if d.get("mac") else None
        ip = norm_ip(d["ip"], lan, pi) if d.get("ip") else None
        if (mac and mac in prot_mac) or (ip and ip in prot_ip):
            raise RenderError("refusing to block a protected admin device")
        if mac:
            blk_mac.append(mac)
        if ip:
            blk_ip.append(ip)

    port_rules = []
    for pb in items("port_blocks"):
        ip = norm_ip(pb["ip"], lan, pi)
        if ip in prot_ip:
            continue
        tag = pb.get("tag", "app")
        if not TAG_RE.match(tag):
            raise RenderError(f"invalid tag {tag!r}")
        by_proto: dict[str, list[str]] = {}
        for r in pb.get("rules", []):
            proto = r.get("proto")
            if proto not in ("tcp", "udp"):
                raise RenderError(f"invalid protocol {proto!r}")
            by_proto.setdefault(proto, []).append(norm_ports(r["ports"]))
        for proto, ports in sorted(by_proto.items()):
            port_rules.append(
                f'    ip saddr {ip} {proto} dport {{ {", ".join(sorted(set(ports)))} }} counter reject comment "pb {ip} {tag}"'
            )

    acct = []
    for d in items("accounting"):
        ip = norm_ip(d["ip"], lan, pi)
        acct.append(ip)
    acct = sorted(set(acct), key=lambda s: ipaddress.IPv4Address(s))

    lockdown = bool(state.get("lockdown"))
    lan_net = str(lan)

    L: list[str] = []
    a = L.append
    # Create-then-delete makes the script idempotent and the swap atomic.
    a("table inet ff {}")
    a("delete table inet ff")
    a("table inet ff {")
    L.append(_set_block("protected_mac", "ether_addr", prot_mac).rstrip("\n"))
    L.append(_set_block("protected_v4", "ipv4_addr", prot_ip).rstrip("\n"))
    L.append(_set_block("blocked_mac", "ether_addr", blk_mac).rstrip("\n"))
    L.append(_set_block("blocked_v4", "ipv4_addr", blk_ip).rstrip("\n"))

    # ---------------- input: traffic to the Pi itself ----------------
    a("  chain input {")
    a("    type filter hook input priority filter; policy drop;")
    a('    iif "lo" accept')
    a("    ct state invalid drop")
    a("    ct state established,related accept")
    a("    meta l4proto icmp limit rate 20/second accept")
    a("    meta l4proto ipv6-icmp accept")
    a(f'    iifname "{LAN}" udp dport 67 accept')
    a(f'    iifname "{LAN}" ip saddr {lan_net} udp dport 53 accept')
    a(f'    iifname "{LAN}" ip saddr {lan_net} tcp dport 53 accept')
    ports = ", ".join(str(p) for p in MGMT_TCP_PORTS)
    if c.get("mgmt_access", "lan") == "admins":
        a(f'    iifname "{LAN}" ip saddr @protected_v4 tcp dport {{ {ports} }} accept')
    else:
        a(f'    iifname "{LAN}" ip saddr {lan_net} tcp dport {{ {ports} }} accept')
    # the Pi's own DHCP client (before cutover, or on the WAN in gateway mode)
    a(f'    iifname "{LAN}" udp sport 67 udp dport 68 accept')
    if not single:
        a(f'    iifname "{WAN}" udp sport 67 udp dport 68 accept')
    a('    counter comment "input_drop"')
    a("  }")

    # ---------------- forward: client traffic routed by the Pi ----------------
    a("  chain forward {")
    a("    type filter hook forward priority filter; policy drop;")
    if c.get("block_ipv6_forward", True):
        a('    meta nfproto ipv6 counter drop comment "ipv6_drop"')
    if lockdown:
        a('    ip saddr != @protected_v4 ip daddr != @protected_v4 counter drop comment "lockdown"')
    a('    ether saddr @blocked_mac counter drop comment "blocked_mac"')
    a('    ip saddr @blocked_v4 counter drop comment "blocked_out"')
    a('    ip daddr @blocked_v4 counter drop comment "blocked_in"')
    if c.get("block_dot", True):
        a('    ip saddr != @protected_v4 tcp dport 853 counter reject comment "dot_block"')
        a('    ip saddr != @protected_v4 udp dport 853 counter reject comment "doq_block"')
    a("    jump ports")
    a("    ct state invalid drop")
    a("    jump acct")
    a("    ct state established,related accept")
    if single:
        a(f'    iifname "{LAN}" oifname "{LAN}" ip saddr {lan_net} ip daddr != {lan_net} accept')
    else:
        a(f'    iifname "{LAN}" oifname "{WAN}" ip saddr {lan_net} accept')
    a('    counter comment "forward_drop"')
    a("  }")

    a("  chain ports {")
    L.extend(port_rules)
    a("  }")

    a("  chain acct {")
    for ip in acct:
        a(f'    ip saddr {ip} counter comment "up {ip}"')
        a(f'    ip daddr {ip} counter comment "dn {ip}"')
    a("  }")

    # ---------------- NAT ----------------
    a("  chain dstnat {")
    a("    type nat hook prerouting priority dstnat; policy accept;")
    if c.get("force_dns", True):
        for proto in ("udp", "tcp"):
            a(
                f'    iifname "{LAN}" ip saddr {lan_net} ip saddr != {pi} ip daddr != {pi} '
                f'{proto} dport 53 counter dnat ip to {pi} comment "dns_redirect_{proto}"'
            )
    a("  }")
    a("  chain srcnat {")
    a("    type nat hook postrouting priority srcnat; policy accept;")
    if single:
        a(f'    oifname "{LAN}" ip saddr {lan_net} ip daddr != {lan_net} masquerade')
    else:
        a(f'    oifname "{WAN}" masquerade')
    a("  }")
    a("}")
    return "\n".join(L) + "\n"


def parse_counters(nft_json: dict) -> dict[str, dict]:
    """Extract {comment: {packets, bytes}} from `nft -j list table inet ff`."""
    out: dict[str, dict] = {}
    for item in nft_json.get("nftables", []):
        rule = item.get("rule")
        if not rule or "comment" not in rule:
            continue
        for e in rule.get("expr", []):
            if isinstance(e, dict) and "counter" in e and isinstance(e["counter"], dict):
                out[rule["comment"]] = {
                    "packets": int(e["counter"].get("packets", 0)),
                    "bytes": int(e["counter"].get("bytes", 0)),
                }
    return out
