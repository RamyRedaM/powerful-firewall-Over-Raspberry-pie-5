"""DHCP reservation file written by ff-policyd, including direct-to-router tags."""
import importlib

import pytest


@pytest.fixture()
def engine(tmp_path, monkeypatch):
    monkeypatch.setenv("FF_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("FF_DHCP_HOSTS", str(tmp_path / "dhcp-hosts"))
    import ff_policyd
    importlib.reload(ff_policyd)
    monkeypatch.setattr(ff_policyd, "SYSTEMCTL", "/nonexistent")
    cfg = {"mode": "single", "lan_if": "eth0", "pi_ip": "192.168.1.53", "lan_cidr": "192.168.1.0/24", "fail_mode": "closed"}
    return ff_policyd, ff_policyd.Engine(cfg), tmp_path / "dhcp-hosts"


def test_reservations_and_direct_tag(engine):
    mod, e, path = engine
    r = e.set_reservations([{"mac": "AA:BB:CC:DD:EE:01", "ip": "192.168.1.61", "name": "iptv-box", "direct": True},
                            {"mac": "aa:bb:cc:dd:ee:02", "direct": True},
                            {"mac": "aa:bb:cc:dd:ee:03", "ip": "192.168.1.62", "name": "kid-tablet"}])
    assert r["ok"] and r["count"] == 3
    lines = path.read_text().splitlines()[1:]
    assert lines == ["aa:bb:cc:dd:ee:01,set:direct,192.168.1.61,iptv-box", "aa:bb:cc:dd:ee:02,set:direct",
                     "aa:bb:cc:dd:ee:03,192.168.1.62,kid-tablet"]


@pytest.mark.parametrize("bad", [
    [{"mac": "aa:bb:cc:dd:ee:01"}],                                   # no IP and not direct
    [{"mac": "aa:bb:cc:dd:ee:01", "ip": "10.0.0.1"}],                 # outside LAN
    [{"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.53"}],             # the Pi
    [{"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.60", "name": "a,b"}],
    [{"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.60"}, {"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.1.60"}],
])
def test_reservations_rejected(engine, bad):
    _, e, path = engine
    assert not e.set_reservations(bad)["ok"]
    assert not path.exists()
