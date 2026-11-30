#!/usr/bin/env python3
"""Text-mode Pi screen for small SPI / framebuffer displays where a browser is too heavy.

Reads the same /api/kiosk endpoint as the browser kiosk and redraws the
console every 5 seconds using plain ANSI escape codes (no dependencies).
"""
import json
import shutil
import sys
import time
import urllib.request

URL = "http://127.0.0.1:8080/api/kiosk"
G, R, Y, B, DIM, BOLD, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[2m", "\033[1m", "\033[0m"


def rate(bps):
    return f"{bps / 1e6:.1f} Mb/s" if bps >= 1e6 else f"{bps / 1e3:.0f} kb/s"


def size(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000:
            return f"{n:.1f} {u}"
        n /= 1000
    return f"{n:.1f} PB"


def draw(k, err=None):
    cols, _ = shutil.get_terminal_size((60, 20))
    out = ["\033[2J\033[H"]
    if err:
        out.append(f"{R}{BOLD}Dashboard service not responding{RESET}\n{DIM}{err}{RESET}\n")
        sys.stdout.write("".join(out))
        sys.stdout.flush()
        return
    up = k["wan"].get("up") is not False
    state = f"{R}LOCKDOWN{RESET}" if k["emergency"] else (f"{G}ONLINE{RESET}" if up else f"{R}INTERNET DOWN{RESET}")
    out.append(f"{BOLD}Family Firewall{RESET}  {state}   {time.strftime('%H:%M')}\n")
    out.append("-" * min(cols, 60) + "\n")
    out.append(f"Down {B}{BOLD}{rate(k['now']['down_bps']):>12}{RESET}   Up {rate(k['now']['up_bps']):>12}\n")
    out.append(f"Devices online {k['devices_online']}/{k['devices_total']}   Paused {Y}{k['paused']}{RESET}\n")
    if k.get("dns"):
        out.append(f"DNS blocked {k['dns']['blocked']:,} of {k['dns']['queries']:,}\n")
    out.append(f"Used today {size(k['today']['down'] + k['today']['up'])}\n")
    out.append(f"CPU {k.get('cpu') or 0:.0f}%  Temp {k.get('temp_c') or '--'} C  SSD {k.get('disk') or 0:.0f}%\n")
    chk = lambda ok, n: f"{G if ok else R}{n}{RESET}"  # noqa: E731
    out.append(f"{chk(k['firewall_ok'], 'Firewall')}  {chk(k['dns_ok'], 'DNS')}  {chk(k['dhcp_ok'], 'DHCP')}"
               + (f"  {R}{k['alerts']} alerts{RESET}" if k["alerts"] else "") + "\n")
    out.append(f"{DIM}Admin: https://{k['pi_ip']}{RESET}\n")
    sys.stdout.write("".join(out))
    sys.stdout.flush()


def main():
    sys.stdout.write("\033[?25l")  # hide cursor
    while True:
        try:
            with urllib.request.urlopen(URL, timeout=4) as r:
                draw(json.load(r))
        except Exception as exc:  # keep the screen alive whatever happens
            draw(None, str(exc))
        time.sleep(5)


if __name__ == "__main__":
    main()
