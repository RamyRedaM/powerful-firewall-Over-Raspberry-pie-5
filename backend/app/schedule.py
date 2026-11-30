"""Schedule evaluation in local wall-clock time.

A schedule is a list of windows: {"days": [0..6], "start": "HH:MM", "end": "HH:MM"}
with 0 = Monday. A window whose end is earlier than (or equal to) its start
runs overnight: it starts on the listed day and ends the next morning.
start == end means the whole day.

Evaluating in local wall-clock time is what parents expect ("bedtime is
21:00") and handles daylight-saving changes naturally: 21:00 stays 21:00.
The scheduler is level-triggered (it asks "what should be true right now?"
every few seconds) so a reboot, crash or late tick can never "miss" a
transition; it simply converges to the correct state.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from zoneinfo import ZoneInfo

HM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def parse_hm(s: str) -> int:
    m = HM_RE.match(s or "")
    if not m:
        raise ValueError(f"time must be HH:MM, got {s!r}")
    return int(m.group(1)) * 60 + int(m.group(2))


def validate_windows(windows: list) -> list:
    if not isinstance(windows, list) or not windows or len(windows) > 50:
        raise ValueError("a schedule needs 1 to 50 time windows")
    out = []
    for w in windows:
        days = sorted({int(d) for d in w.get("days", [])})
        if not days or any(d < 0 or d > 6 for d in days):
            raise ValueError("pick at least one day (0=Mon .. 6=Sun)")
        parse_hm(w["start"])
        parse_hm(w["end"])
        out.append({"days": days, "start": w["start"], "end": w["end"]})
    return out


def _windows(sched: dict) -> list:
    w = sched.get("windows")
    return json.loads(w) if isinstance(w, str) else (w or [])


def window_active(win: dict, local: dt.datetime) -> bool:
    s, e = parse_hm(win["start"]), parse_hm(win["end"])
    t = local.hour * 60 + local.minute
    wd = local.weekday()
    days = set(win["days"])
    if s == e:
        return wd in days
    if s < e:
        return wd in days and s <= t < e
    # overnight: today's evening part, or the morning part of a window that started yesterday
    return (wd in days and t >= s) or (((wd - 1) % 7) in days and t < e)


def _date_ok(sched: dict, local: dt.datetime, holidays: set[str]) -> bool:
    d = local.date().isoformat()
    if sched.get("start_date") and d < sched["start_date"]:
        return False
    if sched.get("end_date") and d > sched["end_date"]:
        return False
    if sched.get("skip_holidays") and d in holidays:
        return False
    return True


def schedule_active(sched: dict, now_utc: dt.datetime, tz: str, holidays: set[str] | None = None) -> bool:
    local = now_utc.astimezone(ZoneInfo(tz))
    if not _date_ok(sched, local, holidays or set()):
        return False
    return any(window_active(w, local) for w in _windows(sched))


def boundaries(sched: dict, start_utc: dt.datetime, tz: str, days: int = 8) -> list[dt.datetime]:
    """UTC instants within the horizon where this schedule may switch state."""
    zone = ZoneInfo(tz)
    local0 = start_utc.astimezone(zone)
    out = set()
    for offset in range(-1, days + 1):
        day = local0.date() + dt.timedelta(days=offset)
        for w in _windows(sched):
            for hm in (w["start"], w["end"]):
                m = parse_hm(hm)
                local = dt.datetime(day.year, day.month, day.day, m // 60, m % 60, tzinfo=zone)
                out.add(local.astimezone(dt.timezone.utc))
        # date-range / holiday edges happen at local midnight
        midnight = dt.datetime(day.year, day.month, day.day, tzinfo=zone)
        out.add(midnight.astimezone(dt.timezone.utc))
    end = start_utc + dt.timedelta(days=days)
    return sorted(t for t in out if start_utc < t <= end)


def describe(sched: dict) -> str:
    parts = []
    for w in _windows(sched):
        days = w["days"]
        if days == list(range(7)):
            d = "Every day"
        elif days == [0, 1, 2, 3, 4]:
            d = "Mon to Fri"
        elif days == [5, 6]:
            d = "Weekends"
        else:
            d = ", ".join(DAY_NAMES[i] for i in days)
        overnight = parse_hm(w["end"]) <= parse_hm(w["start"]) and w["start"] != w["end"]
        span = "all day" if w["start"] == w["end"] else f"{w['start']} to {w['end']}" + (" (next day)" if overnight else "")
        parts.append(f"{d}, {span}")
    return "; ".join(parts)
