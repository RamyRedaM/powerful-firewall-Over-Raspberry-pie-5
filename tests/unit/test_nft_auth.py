"""nftables renderer and authentication primitives."""
import shutil
import subprocess
import time

import pytest

from backend.app import auth
from nft_render import RenderError, parse_counters, render

CFG = dict(mode="single", lan_if="eth0", wan_if="eth1", pi_ip="192.168.1.53", lan_cidr="192.168.1.0/24")
STATE = {"protected": [{"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.10"}],
         "blocked": [{"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.1.60"}],
         "port_blocks": [{"ip": "192.168.1.61", "tag": "steam", "rules": [{"proto": "udp", "ports": "27015-27050"}]}],
         "accounting": [{"ip": "192.168.1.60"}, {"ip": "192.168.1.61"}]}
NFT = shutil.which("nft")


def test_render_contains_core_rules():
    t = render(CFG, STATE)
    assert "delete table inet ff" in t
    assert "elements = { 192.168.1.60 }" in t
    assert 'meta nfproto ipv6 counter drop comment "ipv6_drop"' in t
    assert "dnat ip to 192.168.1.53" in t
    assert 'oifname "eth0" ip saddr 192.168.1.0/24 ip daddr != 192.168.1.0/24 masquerade' in t
    assert 'counter comment "up 192.168.1.61"' in t


def test_gateway_mode_masquerades_on_wan():
    t = render(dict(CFG, mode="gateway"), STATE)
    assert 'oifname "eth1" masquerade' in t
    assert 'iifname "eth0" oifname "eth1"' in t


@pytest.mark.parametrize("bad", [
    {"blocked": [{"ip": "10.0.0.5"}]},                        # outside LAN
    {"blocked": [{"ip": "192.168.1.53"}]},                    # the Pi itself
    {"blocked": [{"mac": "zz:bb:cc:dd:ee:02"}]},               # bad MAC
    {"blocked": [{"ip": "192.168.1.60; flush ruleset"}]},     # injection
    {"port_blocks": [{"ip": "192.168.1.61", "tag": "x", "rules": [{"proto": "icmp", "ports": "1"}]}]},
    {"port_blocks": [{"ip": "192.168.1.61", "tag": "x", "rules": [{"proto": "tcp", "ports": "99999"}]}]},
    {"port_blocks": [{"ip": "192.168.1.61", "tag": "x\" accept", "rules": [{"proto": "tcp", "ports": "80"}]}]},
    {"protected": [{"ip": "192.168.1.60"}], "blocked": [{"ip": "192.168.1.60"}]},  # never block an admin device
])
def test_render_rejects_bad_input(bad):
    with pytest.raises(RenderError):
        render(CFG, bad)


def test_bad_interface_name_rejected():
    with pytest.raises(RenderError):
        render(dict(CFG, lan_if="eth0; reboot"), {})


@pytest.mark.skipif(not NFT, reason="nft binary not available")
@pytest.mark.parametrize("mode", ["single", "gateway"])
@pytest.mark.parametrize("lockdown", [False, True])
def test_nft_accepts_ruleset(mode, lockdown):
    t = render(dict(CFG, mode=mode, mgmt_access="admins"), dict(STATE, lockdown=lockdown))
    r = subprocess.run([NFT, "-c", "-f", "-"], input=t, text=True, capture_output=True)
    assert r.returncode == 0, r.stderr


def test_parse_counters():
    j = {"nftables": [{"rule": {"comment": "up 192.168.1.60", "expr": [{"match": {}}, {"counter": {"packets": 3, "bytes": 900}}]}},
                      {"rule": {"expr": [{"counter": {"packets": 1, "bytes": 1}}]}}]}
    assert parse_counters(j) == {"up 192.168.1.60": {"packets": 3, "bytes": 900}}


def test_password_hash_roundtrip():
    h = auth.hash_password("Firewall")
    assert h.startswith("scrypt$") and "Firewall" not in h
    assert auth.verify_password("Firewall", h)
    assert not auth.verify_password("firewall", h)
    assert auth.hash_password("Firewall") != h          # salted


def test_password_policy():
    assert auth.password_problems("Firewall")
    assert auth.password_problems("short1!")
    assert not auth.password_problems("Dune-Sunset-42", "admin")


def test_totp_known_vector():
    # RFC 6238 SHA1 test secret "12345678901234567890" -> 94287082 at T=59 (8 digits); we use 6 digits
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert auth.totp_now(secret, 59) == "287082"
    assert auth.totp_verify(secret, "287082", 59)
    assert not auth.totp_verify(secret, "000000", 59)


def test_login_limiter():
    lim = auth.LoginLimiter(max_fail=3, window=60)
    for _ in range(3):
        lim.fail("1.2.3.4")
    assert lim.blocked("1.2.3.4") > 0
    assert lim.blocked("5.6.7.8") == 0
    lim.reset("1.2.3.4")
    assert lim.blocked("1.2.3.4") == 0
