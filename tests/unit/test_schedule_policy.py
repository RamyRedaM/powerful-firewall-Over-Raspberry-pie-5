"""Scheduling and policy-precedence tests (spec section 18.2)."""
import datetime as dt
import json
from zoneinfo import ZoneInfo

import pytest

from backend.app import policy
from backend.app import schedule as sch

DXB = "Asia/Dubai"
NY = "America/New_York"


def at(tz, *args):
    return dt.datetime(*args, tzinfo=ZoneInfo(tz)).astimezone(dt.timezone.utc)


BEDTIME = {"id": 1, "windows": json.dumps([{"days": list(range(7)), "start": "21:00", "end": "07:00"}])}
GAMING = {"id": 2, "windows": json.dumps([{"days": [0, 1, 2, 3], "start": "18:00", "end": "20:00"}])}


# ---------------- schedule windows ----------------
@pytest.mark.parametrize("h,m,expected", [(20, 59, False), (21, 0, True), (23, 59, True), (0, 0, True),
                                          (6, 59, True), (7, 0, False), (12, 0, False)])
def test_overnight_every_day(h, m, expected):
    assert sch.schedule_active(BEDTIME, at(DXB, 2026, 11, 30, h, m), DXB) is expected


def test_selected_weekdays_mon_thu():
    # 2026-11-30 is a Monday
    assert sch.schedule_active(GAMING, at(DXB, 2026, 11, 30, 18, 30), DXB)
    assert sch.schedule_active(GAMING, at(DXB, 2026, 12, 3, 19, 59), DXB)          # Thursday
    assert not sch.schedule_active(GAMING, at(DXB, 2026, 12, 4, 18, 30), DXB)      # Friday
    assert not sch.schedule_active(GAMING, at(DXB, 2026, 12, 5, 18, 30), DXB)      # Saturday


def test_weekend_only_and_week_boundary():
    s = {"windows": [{"days": [6], "start": "22:00", "end": "06:00"}]}  # Sunday night into Monday
    assert sch.schedule_active(s, at(DXB, 2026, 12, 6, 23, 0), DXB)               # Sunday 23:00
    assert sch.schedule_active(s, at(DXB, 2026, 12, 7, 5, 59), DXB)               # Monday 05:59
    assert not sch.schedule_active(s, at(DXB, 2026, 12, 7, 23, 0), DXB)           # Monday night


def test_multiple_windows_one_day():
    s = {"windows": [{"days": [0], "start": "07:00", "end": "08:00"}, {"days": [0], "start": "16:00", "end": "18:00"}]}
    assert sch.schedule_active(s, at(DXB, 2026, 11, 30, 7, 30), DXB)
    assert not sch.schedule_active(s, at(DXB, 2026, 11, 30, 12, 0), DXB)
    assert sch.schedule_active(s, at(DXB, 2026, 11, 30, 17, 0), DXB)


def test_whole_day_window():
    s = {"windows": [{"days": [5], "start": "00:00", "end": "00:00"}]}
    assert sch.schedule_active(s, at(DXB, 2026, 12, 5, 13, 0), DXB)
    assert not sch.schedule_active(s, at(DXB, 2026, 12, 6, 13, 0), DXB)


def test_holiday_and_date_range():
    s = {"windows": [{"days": list(range(7)), "start": "16:00", "end": "18:00"}], "skip_holidays": 1,
         "start_date": "2026-12-01", "end_date": "2026-12-31"}
    assert not sch.schedule_active(s, at(DXB, 2026, 11, 30, 17, 0), DXB)          # before start
    assert sch.schedule_active(s, at(DXB, 2026, 12, 1, 17, 0), DXB)
    assert not sch.schedule_active(s, at(DXB, 2026, 12, 2, 17, 0), DXB, {"2026-12-02"})  # holiday
    assert not sch.schedule_active(s, at(DXB, 2027, 1, 1, 17, 0), DXB)            # after end


def test_dst_spring_forward_keeps_wall_clock():
    # New York jumps 02:00 -> 03:00 on 2026-03-08. Bedtime still starts at 21:00 local both days.
    assert sch.schedule_active(BEDTIME, at(NY, 2026, 3, 7, 21, 30), NY)
    assert sch.schedule_active(BEDTIME, at(NY, 2026, 3, 8, 21, 30), NY)
    assert sch.schedule_active(BEDTIME, at(NY, 2026, 3, 8, 3, 30), NY)
    assert not sch.schedule_active(BEDTIME, at(NY, 2026, 3, 8, 7, 30), NY)
    b = sch.boundaries(BEDTIME, at(NY, 2026, 3, 7, 12, 0), NY, 2)
    starts = [t.astimezone(ZoneInfo(NY)) for t in b if t.astimezone(ZoneInfo(NY)).hour == 21]
    assert all(s.minute == 0 for s in starts) and len(starts) >= 2


def test_dst_fall_back():
    # 2026-11-01 01:00-02:00 happens twice in New York. 07:00 end still ends the block.
    assert sch.schedule_active(BEDTIME, at(NY, 2026, 11, 1, 1, 30), NY)
    assert not sch.schedule_active(BEDTIME, at(NY, 2026, 11, 1, 7, 0), NY)


def test_validation():
    with pytest.raises(ValueError):
        sch.validate_windows([{"days": [], "start": "21:00", "end": "07:00"}])
    with pytest.raises(ValueError):
        sch.validate_windows([{"days": [1], "start": "25:00", "end": "07:00"}])
    with pytest.raises(ValueError):
        sch.validate_windows([{"days": [7], "start": "21:00", "end": "07:00"}])
    assert sch.describe({"windows": [{"days": [0, 1, 2, 3, 4], "start": "21:00", "end": "07:00"}]}) == \
        "Mon to Fri, 21:00 to 07:00 (next day)"


# ---------------- policy engine ----------------
def P(pid, name, tt, tid, action, params=None, sid=None, prio=0, **kw):
    return {"id": pid, "name": name, "enabled": 1, "target_type": tt, "target_id": tid, "action": action,
            "params": params or {}, "schedule_id": sid, "priority": prio, "expires_at": kw.get("expires_at")}


def O(oid, tt, tid, kind, start, end, created=None):
    return {"id": oid, "target_type": tt, "target_id": tid, "kind": kind, "starts_at": start, "ends_at": end,
            "created_at": created or start, "cancelled": 0}


KID = {"id": "kid", "group_id": 1, "protected": 0, "approved": 1}
ADMIN = {"id": "adm", "group_id": 2, "protected": 1, "approved": 1}
NEW = {"id": "new", "group_id": None, "protected": 0, "approved": 0}


def ctx(policies=(), overrides=(), **kw):
    return policy.Ctx(tz=DXB, devices=[KID, ADMIN, NEW], policies=list(policies), overrides=list(overrides),
                      schedules={1: BEDTIME, 2: GAMING}, holidays=set(), **kw)


NIGHT = at(DXB, 2026, 11, 30, 22, 0)
DAY = at(DXB, 2026, 11, 30, 12, 0)


def test_group_bedtime_blocks_kid_at_night_only():
    c = ctx([P(1, "Bedtime", "group", "1", "block_internet", sid=1)])
    assert policy.evaluate(c, KID, NIGHT)["internet"] == "blocked"
    assert policy.evaluate(c, KID, DAY)["internet"] == "allowed"


def test_protected_admin_is_never_blocked():
    c = ctx([P(1, "Block", "device", "adm", "block_internet")], emergency=True)
    assert policy.evaluate(c, ADMIN, NIGHT)["internet"] == "allowed"


def test_emergency_beats_everything_else():
    c = ctx([P(1, "Allow", "device", "kid", "allow_internet", prio=100)], emergency=True)
    assert policy.evaluate(c, KID, DAY)["internet"] == "blocked"


def test_device_allow_beats_group_block():
    c = ctx([P(1, "Bedtime", "group", "1", "block_internet", sid=1), P(2, "Exam night", "device", "kid", "allow_internet")])
    r = policy.evaluate(c, KID, NIGHT)
    assert r["internet"] == "allowed" and r["decided_by"]["level"] == "device"


def test_same_level_block_wins_at_equal_priority_allow_wins_with_higher_priority():
    both = [P(1, "Block", "device", "kid", "block_internet"), P(2, "Allow", "device", "kid", "allow_internet")]
    assert policy.evaluate(ctx(both), KID, DAY)["internet"] == "blocked"
    both[1]["priority"] = 5
    assert policy.evaluate(ctx(both), KID, DAY)["internet"] == "allowed"


def test_temporary_pause_and_expiry():
    now = DAY.timestamp()
    c = ctx(overrides=[O(1, "device", "kid", "pause", now - 60, now + 45 * 60)])
    assert policy.evaluate(c, KID, DAY)["internet"] == "blocked"
    later = DAY + dt.timedelta(minutes=46)
    assert policy.evaluate(c, KID, later)["internet"] == "allowed"


def test_one_hour_exception_overrides_schedule():
    now = NIGHT.timestamp()
    c = ctx([P(1, "Bedtime", "group", "1", "block_internet", sid=1)], [O(1, "device", "kid", "allow", now, now + 3600)])
    assert policy.evaluate(c, KID, NIGHT)["internet"] == "allowed"
    assert policy.evaluate(c, KID, NIGHT + dt.timedelta(minutes=61))["internet"] == "blocked"


def test_newest_override_wins_within_level():
    now = DAY.timestamp()
    c = ctx(overrides=[O(1, "device", "kid", "pause", now - 100, now + 600, created=now - 100),
                       O(2, "device", "kid", "allow", now - 10, now + 600, created=now - 10)])
    assert policy.evaluate(c, KID, DAY)["internet"] == "allowed"


def test_policy_expiry():
    c = ctx([P(1, "Grounded", "device", "kid", "block_internet", expires_at=DAY.timestamp() + 60)])
    assert policy.evaluate(c, KID, DAY)["internet"] == "blocked"
    assert policy.evaluate(c, KID, DAY + dt.timedelta(minutes=2))["internet"] == "allowed"


def test_unknown_device_default():
    assert policy.evaluate(ctx(unknown_policy="block"), NEW, DAY)["internet"] == "blocked"
    assert policy.evaluate(ctx(unknown_policy="allow"), NEW, DAY)["internet"] == "allowed"


def test_apps_and_categories_layering():
    c = ctx([P(1, "House", "all", None, "block_categories", {"categories": ["adult", "gambling"]}),
             P(2, "Kids", "group", "1", "block_apps", {"apps": ["tiktok", "roblox"]}),
             P(3, "Roblox ok", "device", "kid", "allow_apps", {"apps": ["roblox"]}),
             P(4, "Gaming nights", "device", "kid", "block_apps", {"apps": ["steam"]}, sid=2)])
    r = policy.evaluate(c, KID, at(DXB, 2026, 11, 30, 19, 0))
    assert r["apps"] == ["steam", "tiktok"]
    assert r["categories"] == ["adult", "gambling"]
    assert r["safe_search"] is True        # adult category forces safe search
    r2 = policy.evaluate(c, KID, DAY)
    assert r2["apps"] == ["tiktok"]


def test_next_transition_overnight():
    c = ctx([P(1, "Bedtime", "group", "1", "block_internet", sid=1)])
    nt = policy.next_transition(c, KID, DAY)
    assert nt["internet"] == "blocked"
    assert dt.datetime.fromtimestamp(nt["at"], ZoneInfo(DXB)).strftime("%H:%M") == "21:00"
    nt2 = policy.next_transition(c, KID, NIGHT)
    assert dt.datetime.fromtimestamp(nt2["at"], ZoneInfo(DXB)).strftime("%a %H:%M") == "Tue 07:00"


def test_direct_device_is_never_filtered():
    tv = {"id": "tv", "group_id": 1, "protected": 0, "approved": 1, "direct": 1}
    c = ctx([P(1, "Bedtime", "group", "1", "block_internet", sid=1),
             P(2, "No apps", "group", "1", "block_apps", {"apps": ["youtube"]})], emergency=False)
    r = policy.evaluate(c, tv, NIGHT)
    assert r["internet"] == "allowed" and r["apps"] == [] and "directly" in r["reason"]
