#!/usr/bin/env python3
"""Configure AdGuard Home for Family Firewall through its own API.

First run: completes AdGuard Home's setup wizard (web UI on 127.0.0.1:3000,
DNS on port 53, an API account whose password lives in firewall.env).
Every run: sets upstream DNS, privacy-friendly retention, Safe Browsing and
the starter block lists. Safe to run again.
"""
import argparse
import base64
import json
import sys
import time
import urllib.error
import urllib.request

UPSTREAMS = ["https://dns.quad9.net/dns-query", "https://cloudflare-dns.com/dns-query"]
BOOTSTRAP = ["9.9.9.9", "1.1.1.1", "149.112.112.112"]
FILTERS = [
    ("AdGuard DNS filter", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"),
    ("HaGeZi Encrypted DNS/VPN/TOR/Proxy bypass", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_52.txt"),
    ("Phishing URL Blocklist (PhishTank and OpenPhish)", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_30.txt"),
]


def load_env(path):
    env = {}
    for line in open(path):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k] = v.strip().strip('"')
    return env


def call(base, method, path, body=None, auth=None, timeout=15):
    # AdGuard Home 1.0 answers 415 to a JSON content type with an empty body: only send it with a body
    req = urllib.request.Request(f"{base}/control/{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode())
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="/etc/family-firewall/firewall.env")
    a = ap.parse_args()
    env = load_env(a.config)
    base = env.get("FF_ADGUARD_URL", "http://127.0.0.1:3000").rstrip("/")
    user, pw = env.get("FF_ADGUARD_USER", "ffadmin"), env["FF_ADGUARD_PASS"]

    for _ in range(30):
        try:
            urllib.request.urlopen(base, timeout=2)
            break
        except urllib.error.HTTPError:
            break
        except Exception:
            time.sleep(1)

    try:
        call(base, "GET", "install/get_addresses")
        unconfigured = True
    except Exception:
        unconfigured = False
    if unconfigured:
        print("    completing AdGuard Home first-run setup")
        call(base, "POST", "install/configure", {
            "web": {"ip": "127.0.0.1", "port": 3000, "status": "", "can_autofix": False},
            "dns": {"ip": "0.0.0.0", "port": 53, "status": "", "can_autofix": False},
            "username": user, "password": pw})
        time.sleep(4)

    auth = (user, pw)
    try:
        call(base, "GET", "status", auth=auth)
    except urllib.error.HTTPError as exc:
        sys.exit(f"AdGuard Home rejected the API account ({exc.code}). If AdGuard was set up before, put its admin "
                 f"user/password into FF_ADGUARD_USER / FF_ADGUARD_PASS in {a.config} and run this again.")

    dns = call(base, "GET", "dns_info", auth=auth)
    dns.update({"upstream_dns": UPSTREAMS, "bootstrap_dns": BOOTSTRAP, "upstream_mode": "load_balance",
                "blocked_response_ttl": 10, "cache_size": 4194304, "cache_optimistic": True, "ratelimit": 0,
                "blocking_mode": "default", "dnssec_enabled": True})
    for k in ("default_local_ptr_upstreams",):
        dns.pop(k, None)
    call(base, "POST", "dns_config", dns, auth=auth)
    # Privacy-friendly defaults: 7 days of query log, 30 days of statistics
    try:
        call(base, "PUT", "querylog/config/update", {"enabled": True, "interval": 7 * 86400 * 1000,
                                                     "anonymize_client_ip": False, "ignored": []}, auth=auth)
        call(base, "PUT", "stats/config/update", {"enabled": True, "interval": 30 * 86400 * 1000, "ignored": []}, auth=auth)
    except urllib.error.HTTPError:
        print("    note: could not set log retention through the API; set it in AdGuard Home settings")
    call(base, "POST", "safebrowsing/enable", auth=auth)
    have = {f["url"] for f in (call(base, "GET", "filtering/status", auth=auth).get("filters") or [])}
    for name, url in FILTERS:
        if url not in have:
            try:
                call(base, "POST", "filtering/add_url", {"name": name, "url": url, "whitelist": False}, auth=auth, timeout=60)
                print(f"    added block list: {name}")
            except urllib.error.HTTPError as exc:
                print(f"    could not add {name}: HTTP {exc.code}")
    print("    AdGuard Home configured (DNS on :53, UI on 127.0.0.1:3000)")


if __name__ == "__main__":
    main()
