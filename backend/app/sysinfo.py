"""Read Raspberry Pi health without root: CPU, RAM, disk, temperature, throttling."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

VCGENCMD = "/usr/bin/vcgencmd"
IP = "/usr/sbin/ip" if os.path.exists("/usr/sbin/ip") else "/usr/bin/ip"

_prev_cpu: tuple[int, int] | None = None

THROTTLE_BITS = {
    0: "Under-voltage now", 1: "ARM frequency capped now", 2: "Throttled now", 3: "Soft temperature limit now",
    16: "Under-voltage has occurred", 17: "Frequency capping has occurred", 18: "Throttling has occurred",
    19: "Soft temperature limit has occurred",
}


def cpu_percent() -> float:
    global _prev_cpu
    try:
        f = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
        vals = list(map(int, f))
        idle, total = vals[3] + vals[4], sum(vals)
    except Exception:
        return 0.0
    if _prev_cpu is None:
        _prev_cpu = (idle, total)
        return 0.0
    di, dt_ = idle - _prev_cpu[0], total - _prev_cpu[1]
    _prev_cpu = (idle, total)
    return round(100 * (1 - di / dt_), 1) if dt_ > 0 else 0.0


def memory() -> dict:
    info = {}
    try:
        for ln in Path("/proc/meminfo").read_text().splitlines():
            k, v = ln.split(":", 1)
            info[k] = int(v.split()[0]) * 1024
    except Exception:
        return {"total": 0, "used": 0, "percent": 0}
    total, avail = info.get("MemTotal", 0), info.get("MemAvailable", 0)
    return {"total": total, "used": total - avail, "percent": round(100 * (total - avail) / total, 1) if total else 0}


def disk(path="/") -> dict:
    u = shutil.disk_usage(path)
    return {"total": u.total, "used": u.used, "free": u.free, "percent": round(100 * u.used / u.total, 1)}


def temperature() -> float | None:
    try:
        return round(int(Path("/sys/class/thermal/thermal_zone0/temp").read_text()) / 1000, 1)
    except Exception:
        return None


def throttled() -> dict:
    if not os.path.exists(VCGENCMD):
        return {"available": False, "flags": []}
    try:
        out = subprocess.run([VCGENCMD, "get_throttled"], capture_output=True, text=True, timeout=3).stdout
        val = int(out.strip().split("=")[1], 16)
        return {"available": True, "raw": hex(val), "flags": [n for b, n in THROTTLE_BITS.items() if val & (1 << b)]}
    except Exception:
        return {"available": False, "flags": []}


def uptime() -> float:
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except Exception:
        return 0.0


def load_avg() -> list[float]:
    try:
        return [round(x, 2) for x in os.getloadavg()]
    except OSError:
        return [0, 0, 0]


def neighbors(dev: str) -> list[dict]:
    try:
        out = subprocess.run([IP, "-j", "neigh", "show", "dev", dev], capture_output=True, text=True, timeout=3).stdout
        return json.loads(out or "[]")
    except Exception:
        return []


def global_ipv6(dev: str) -> list[str]:
    try:
        out = subprocess.run([IP, "-j", "-6", "addr", "show", "dev", dev, "scope", "global"],
                             capture_output=True, text=True, timeout=3).stdout
        data = json.loads(out or "[]")
        return [a["local"] for i in data for a in i.get("addr_info", [])]
    except Exception:
        return []


def iface(dev: str) -> dict:
    base = Path("/sys/class/net") / dev
    def rd(p):
        try:
            return (base / p).read_text().strip()
        except Exception:
            return None
    speed = rd("speed")
    return {"name": dev, "present": base.exists(), "operstate": rd("operstate"),
            "speed_mbps": int(speed) if speed and speed.lstrip("-").isdigit() and int(speed) > 0 else None,
            "mac": rd("address"), "rx_bytes": int(rd("statistics/rx_bytes") or 0),
            "tx_bytes": int(rd("statistics/tx_bytes") or 0), "rx_dropped": int(rd("statistics/rx_dropped") or 0)}


def snapshot() -> dict:
    return {"ts": time.time(), "cpu": cpu_percent(), "memory": memory(), "disk": disk(), "temp_c": temperature(),
            "throttled": throttled(), "uptime": uptime(), "load": load_avg()}
