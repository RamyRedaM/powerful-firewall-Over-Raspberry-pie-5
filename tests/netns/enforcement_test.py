#!/usr/bin/env python3
"""Real-kernel enforcement test using Linux network namespaces (needs root, nft, iproute2).

Builds a miniature home network inside one Linux machine and runs the REAL
ff-policyd daemon against it, then checks from the client namespaces that
traffic is actually allowed, blocked, redirected and counted.

single mode:                                  gateway mode:
  kid  .60 ┐                                    kid .60 ┐
  adm  .10 ├─ br (LAN 192.168.1.0/24)             adm .10 ├─ br ── pi eth0 (.53)   pi eth1 ── inet 198.51.100.2
  oth  .70 ┤     gateway for clients = pi .53     oth .70 ┘                        (WAN 198.51.100.0/24)
  pi   .53 ┤
  rtr  .1  ┘── inet 203.0.113.2

    sudo python3 tests/netns/enforcement_test.py
"""
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from backend.app.integrations import PolicydClient  # noqa: E402

NS = ["ff-kid", "ff-adm", "ff-oth", "ff-pi", "ff-rtr", "ff-inet"]
RESULTS = []
HAVE_V6 = Path("/proc/sys/net/ipv6").exists()


def sh(cmd, check=True, ns=None, **kw):
    if ns:
        cmd = f"ip netns exec {ns} sh -c {shlex.quote(cmd)}"
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd}\n{r.stderr}")
    return r


def cleanup():
    for n in NS:
        sh(f"ip netns del {n}", check=False)
    sh("ip link del ffbr0", check=False)


def veth_to_bridge(ns, ifname, addr, gw=None):
    host = f"v{ns[3:]}"[:15]
    sh(f"ip link add {host} type veth peer name {ifname} netns {ns}")
    sh(f"ip link set {host} master ffbr0 up")
    sh(f"ip addr add {addr} dev {ifname}", ns=ns)
    sh(f"ip link set {ifname} up", ns=ns)
    sh("ip link set lo up", ns=ns)
    if gw:
        sh(f"ip route add default via {gw}", ns=ns)


def tcp(ns, host, port, timeout=2):
    code = (f"import socket,sys; s=socket.socket(); s.settimeout({timeout}); "
            f"sys.exit(0 if s.connect_ex(('{host}',{port}))==0 else 1)")
    return sh(f"python3 -c \"{code}\"", ns=ns, check=False).returncode == 0


def udp_query(ns, host, port, timeout=2):
    code = (f"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout({timeout}); "
            f"s.sendto(b'q',('{host}',{port}));\ntry: print(s.recv(64).decode())\nexcept Exception as e: print('ERR',type(e).__name__)")
    return sh(f"python3 -c \"{code}\"", ns=ns, check=False).stdout.strip()


def server(ns, kind, port, reply):
    if kind == "tcp":
        code = (f"import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); "
                f"s.bind(('0.0.0.0',{port})); s.listen(50)\nwhile True:\n c,_=s.accept(); c.send(b'{reply}'); c.close()")
    else:
        code = (f"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('0.0.0.0',{port}))\n"
                f"while True:\n d,a=s.recvfrom(64); s.sendto(b'{reply}',a)")
    return subprocess.Popen(["ip", "netns", "exec", ns, "python3", "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}{('  (' + detail + ')') if detail and not cond else ''}")


def start_policyd(tmp, env_text):
    (tmp / "firewall.env").write_text(env_text)
    env = dict(os.environ, FF_CONFIG=str(tmp / "firewall.env"), FF_STATE_DIR=str(tmp / "state"),
               FF_POLICYD_SOCK=str(tmp / "policyd.sock"), FF_DHCP_HOSTS=str(tmp / "dhcp-hosts"),
               FF_NFT_BIN=shutil.which("nft"))
    p = subprocess.Popen(["ip", "netns", "exec", "ff-pi", sys.executable, str(ROOT / "policyd/ff_policyd.py"), "serve"],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for _ in range(50):
        if (tmp / "policyd.sock").exists():
            break
        time.sleep(0.1)
    time.sleep(0.3)
    return p, PolicydClient(tmp / "policyd.sock")


def counters(cli):
    return cli.counters()["counters"]


def rule_counter(name):
    out = sh("nft -j list table inet ff", ns="ff-pi").stdout
    for item in json.loads(out)["nftables"]:
        r = item.get("rule")
        if r and r.get("comment") == name:
            for e in r["expr"]:
                if "counter" in e:
                    return e["counter"]["packets"]
    return 0


def build_common():
    cleanup()
    for n in NS:
        sh(f"ip netns add {n}")
    sh("ip link add ffbr0 type bridge && ip link set ffbr0 up")
    sh("sysctl -qw net.bridge.bridge-nf-call-iptables=0", check=False)


def single_mode(tmp):
    print("\n== single-port mode ==")
    build_common()
    veth_to_bridge("ff-kid", "eth0", "192.168.1.60/24", "192.168.1.53")
    veth_to_bridge("ff-adm", "eth0", "192.168.1.10/24", "192.168.1.53")
    veth_to_bridge("ff-oth", "eth0", "192.168.1.70/24", "192.168.1.53")
    veth_to_bridge("ff-pi", "eth0", "192.168.1.53/24", "192.168.1.1")
    veth_to_bridge("ff-rtr", "eth0", "192.168.1.1/24")
    sh("ip link add wan type veth peer name eth0 netns ff-inet", ns="ff-rtr")
    sh("ip addr add 203.0.113.1/24 dev wan && ip link set wan up", ns="ff-rtr")
    sh("ip addr add 203.0.113.2/24 dev eth0 && ip link set eth0 up && ip link set lo up", ns="ff-inet")
    sh("ip route add default via 203.0.113.1", ns="ff-inet")
    sh("sysctl -qw net.ipv4.ip_forward=1", ns="ff-rtr")
    for k in ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf.eth0.send_redirects=0"):
        sh(f"sysctl -qw {k}", ns="ff-pi")
    if HAVE_V6:
        # IPv6 bypass probe: worst case, the Pi has IPv6 forwarding on and the kid routes v6 through it
        sh("sysctl -qw net.ipv6.conf.all.forwarding=1", ns="ff-pi")
        sh("ip -6 addr add fd00:1::53/64 dev eth0 nodad", ns="ff-pi")
        sh("ip -6 addr add fd00:1::60/64 dev eth0 nodad && ip -6 route add default via fd00:1::53", ns="ff-kid")
    procs = [server("ff-inet", "tcp", 8000, "inet"), server("ff-inet", "udp", 53, "upstream-dns"),
             server("ff-inet", "tcp", 853, "dot"), server("ff-inet", "udp", 27015, "game"),
             server("ff-pi", "udp", 53, "pi-dns"), server("ff-pi", "tcp", 22, "ssh"), server("ff-pi", "tcp", 3000, "agh")]
    time.sleep(0.5)
    check("baseline: kid reaches internet before firewall", tcp("ff-kid", "203.0.113.2", 8000))

    env = ("FF_MODE=single\nFF_LAN_IF=eth0\nFF_PI_IP=192.168.1.53\nFF_LAN_CIDR=192.168.1.0/24\nFF_FAIL_MODE=closed\n"
           "FF_MGMT_ACCESS=lan\n")
    pd, cli = start_policyd(tmp, env)
    try:
        base = {"protected": [{"ip": "192.168.1.10"}], "accounting": [{"ip": "192.168.1.60"}, {"ip": "192.168.1.70"}]}
        r = cli.apply(base)
        check("policyd applies base ruleset", r.get("ok"), str(r))
        check("allowed device reaches internet (routed via Pi, NAT)", tcp("ff-kid", "203.0.113.2", 8000))
        check("plain DNS to an outside server is redirected to the Pi", udp_query("ff-kid", "203.0.113.2", 53) == "pi-dns")
        check("DNS-over-TLS (853) is refused", not tcp("ff-kid", "203.0.113.2", 853))
        check("admin device may use DoT (protected)", tcp("ff-adm", "203.0.113.2", 853))
        if HAVE_V6:
            sh("ping -6 -c1 -W1 fd00:2::99", ns="ff-kid", check=False)
            check("IPv6 through the Pi is dropped (no IPv6 bypass)", rule_counter("ipv6_drop") >= 1)
        else:
            print("  SKIP  IPv6 forwarding test (this kernel has IPv6 disabled)")
        check("dashboard/SSH port reachable from LAN", tcp("ff-kid", "192.168.1.53", 22))
        check("AdGuard UI port 3000 NOT reachable from LAN", not tcp("ff-kid", "192.168.1.53", 3000))

        c0 = counters(cli).get("dn 192.168.1.60", 0)
        for _ in range(5):
            tcp("ff-kid", "203.0.113.2", 8000)
        c1 = counters(cli)
        check("per-device byte counters increase", c1.get("dn 192.168.1.60", 0) > c0 and c1.get("up 192.168.1.60", 0) > 0)

        r = cli.apply({**base, "blocked": [{"ip": "192.168.1.60", "mac": sh("cat /sys/class/net/eth0/address", ns="ff-kid").stdout.strip()}]})
        check("block applied", r.get("ok"), str(r))
        check("blocked device cannot reach internet (IPv4)", not tcp("ff-kid", "203.0.113.2", 8000))
        check("other device still online", tcp("ff-oth", "203.0.113.2", 8000))
        check("blocked device still gets DNS from the Pi", udp_query("ff-kid", "192.168.1.53", 53) == "pi-dns")
        check("blocked device still reaches the Pi (management stays up)", tcp("ff-kid", "192.168.1.53", 22))
        check("byte counters survive a ruleset re-apply", counters(cli).get("dn 192.168.1.60", 0) >= c1.get("dn 192.168.1.60", 0))
        sets = cli.sets()["sets"]
        check("verify: kernel set lists the blocked IP", "192.168.1.60" in sets["blocked_v4"])

        r = cli.apply({**base, "blocked": [{"ip": "192.168.1.10"}]})
        check("refuses to block a protected admin device", not r.get("ok"))
        r = cli.apply({**base, "blocked": [{"ip": "192.168.1.60; flush ruleset"}]})
        check("rejects injection attempt", not r.get("ok"))
        check("failed update leaves previous rules in force (atomic)", not tcp("ff-kid", "203.0.113.2", 8000))

        r = cli.apply({**base, "port_blocks": [{"ip": "192.168.1.60", "tag": "steam", "rules": [{"proto": "udp", "ports": "27015-27050"}]}]})
        check("port profile: game port blocked", "ERR" in udp_query("ff-kid", "203.0.113.2", 27015))
        check("port profile: web still works", tcp("ff-kid", "203.0.113.2", 8000))
        check("port profile does not affect others", udp_query("ff-oth", "203.0.113.2", 27015) == "game")

        cli.apply({**base, "lockdown": True})
        check("lockdown: kid offline", not tcp("ff-kid", "203.0.113.2", 8000))
        check("lockdown: other offline", not tcp("ff-oth", "203.0.113.2", 8000))
        check("lockdown: protected admin online", tcp("ff-adm", "203.0.113.2", 8000))

        # persistence: restart the daemon, rules restored from desired.json
        cli.apply({**base, "blocked": [{"ip": "192.168.1.60"}]})
        pd.terminate(); pd.wait()
        sh("nft delete table inet ff", ns="ff-pi")
        check("(simulated reboot) rules gone", tcp("ff-kid", "203.0.113.2", 8000))
        pd, cli = start_policyd(tmp, env)
        check("after restart the block is restored", not tcp("ff-kid", "203.0.113.2", 8000) and tcp("ff-oth", "203.0.113.2", 8000))
        r = cli.rollback()
        check("rollback to last known-good works", r.get("ok"))

        # fail-closed: saved policy unreadable and no last-good
        pd.terminate(); pd.wait()
        sh("nft delete table inet ff", ns="ff-pi")
        (tmp / "state/desired.json").write_text("{broken")
        (tmp / "state/last-good.nft").unlink()
        pd, cli = start_policyd(tmp, env)
        check("fail-closed: unreadable policy at boot => clients offline", not tcp("ff-oth", "203.0.113.2", 8000))
        check("fail-closed: Pi itself still reachable for repair", tcp("ff-oth", "192.168.1.53", 22))
        pd.terminate(); pd.wait()

        # management restricted to admin devices
        env2 = env.replace("FF_MGMT_ACCESS=lan", "FF_MGMT_ACCESS=admins")
        sh("nft delete table inet ff", ns="ff-pi", check=False)
        (tmp / "state/desired.json").unlink(missing_ok=True)
        pd, cli = start_policyd(tmp, env2)
        cli.apply(base)
        check("admins-only management: kid cannot open the dashboard port", not tcp("ff-kid", "192.168.1.53", 22))
        check("admins-only management: admin can", tcp("ff-adm", "192.168.1.53", 22))
        # peer credential check: an unprivileged user cannot talk to the daemon
        nob = sh(f"su -s /bin/sh nobody -c \"python3 -c 'import socket;s=socket.socket(socket.AF_UNIX);s.connect(\\\"{tmp}/policyd.sock\\\");s.send(b\\\"{{}}\\\\n\\\");print(s.recv(200))'\"", check=False)
        check("unprivileged user is refused by policyd", "permission denied" in (nob.stdout + nob.stderr) or nob.returncode != 0)
    finally:
        pd.terminate()
        for p in procs:
            p.kill()


def gateway_mode(tmp):
    print("\n== gateway mode (two interfaces) ==")
    build_common()
    veth_to_bridge("ff-kid", "eth0", "192.168.1.60/24", "192.168.1.53")
    veth_to_bridge("ff-oth", "eth0", "192.168.1.70/24", "192.168.1.53")
    veth_to_bridge("ff-pi", "eth0", "192.168.1.53/24")
    sh("ip link add eth1 type veth peer name eth0 netns ff-inet", ns="ff-pi")
    sh("ip addr add 198.51.100.1/24 dev eth1 && ip link set eth1 up && ip route add default via 198.51.100.2", ns="ff-pi")
    sh("ip addr add 198.51.100.2/24 dev eth0 && ip link set eth0 up && ip link set lo up", ns="ff-inet")
    sh("sysctl -qw net.ipv4.ip_forward=1", ns="ff-pi")
    procs = [server("ff-inet", "tcp", 8000, "inet")]
    time.sleep(0.4)
    env = ("FF_MODE=gateway\nFF_LAN_IF=eth0\nFF_WAN_IF=eth1\nFF_PI_IP=192.168.1.53\nFF_LAN_CIDR=192.168.1.0/24\n"
           "FF_FAIL_MODE=closed\n")
    (tmp / "state").mkdir(exist_ok=True)
    for f in (tmp / "state").glob("*"):
        f.unlink()
    pd, cli = start_policyd(tmp, env)
    try:
        cli.apply({"accounting": [{"ip": "192.168.1.60"}]})
        check("gateway: client reaches internet through NAT (no route back without it)", tcp("ff-kid", "198.51.100.2", 8000))
        check("gateway: SSH from WAN side is refused", not tcp("ff-inet", "198.51.100.1", 22))
        cli.apply({"blocked": [{"ip": "192.168.1.60"}]})
        check("gateway: blocked device offline", not tcp("ff-kid", "198.51.100.2", 8000))
        check("gateway: other device online", tcp("ff-oth", "198.51.100.2", 8000))
    finally:
        pd.terminate()
        for p in procs:
            p.kill()


def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    tmp = Path(tempfile.mkdtemp(prefix="ff-netns-"))
    (tmp / "state").mkdir()
    try:
        single_mode(tmp)
        gateway_mode(tmp)
    finally:
        cleanup()
    ok = sum(1 for _, r in RESULTS if r)
    print(f"\n{ok}/{len(RESULTS)} enforcement checks passed")
    sys.exit(0 if ok == len(RESULTS) else 1)


if __name__ == "__main__":
    main()
