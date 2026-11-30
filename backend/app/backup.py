"""Configuration backup and restore (JSON). Traffic history is not included."""
from __future__ import annotations

import json
import time
from pathlib import Path

CONFIG_TABLES = ["people", "groups", "devices", "schedules", "schedule_exceptions", "policies", "overrides",
                 "app_profiles", "custom_categories", "domain_rules", "settings", "users"]
FORMAT = "family-firewall-backup"
VERSION = 1


def export(db) -> dict:
    data = {"format": FORMAT, "version": VERSION, "created_at": time.time(), "tables": {}}
    for t in CONFIG_TABLES:
        rows = db.q(f"SELECT * FROM {t}")  # table names come from the fixed list above
        if t == "users":
            for r in rows:
                r.pop("totp_secret", None)  # second factor is never exported
        data["tables"][t] = rows
    return data


def validate(data: dict) -> None:
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise ValueError("This is not a Family Firewall backup file.")
    if int(data.get("version", 0)) > VERSION:
        raise ValueError("Backup was made by a newer version. Upgrade first.")
    if not isinstance(data.get("tables"), dict):
        raise ValueError("Backup has no tables.")


def restore(db, data: dict) -> dict:
    validate(data)
    counts = {}
    order = [t for t in CONFIG_TABLES if t in data["tables"]]
    with db.tx() as c:
        cols_of = {t: [r[1] for r in c.execute(f"PRAGMA table_info({t})")] for t in order}
        c.execute("PRAGMA defer_foreign_keys=ON")
        for t in reversed(order):
            if t == "users":
                continue
            c.execute(f"DELETE FROM {t}")
        for t in order:
            rows = data["tables"][t]
            cols = cols_of[t]
            n = 0
            for r in rows:
                keep = {k: v for k, v in r.items() if k in cols}
                if t == "users":
                    # restore accounts but never overwrite an existing user's current password/2FA
                    if c.execute("SELECT 1 FROM users WHERE username=?", (keep.get("username"),)).fetchone():
                        continue
                    keep.pop("id", None)
                    keep["totp_enabled"] = 0
                ph = ",".join("?" for _ in keep)
                c.execute(f"INSERT INTO {t}({','.join(keep)}) VALUES({ph})", list(keep.values()))
                n += 1
            counts[t] = n
    return counts


def write_file(db, directory: Path, note: str = "") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    name = time.strftime("ff-backup-%Y%m%d-%H%M%S.json")
    p = directory / name
    p.write_text(json.dumps(export(db), indent=1, default=str))
    p.chmod(0o600)
    db.x("INSERT INTO backups(ts,filename,size,note) VALUES(?,?,?,?)", (time.time(), name, p.stat().st_size, note))
    # keep the newest 30
    for old in sorted(directory.glob("ff-backup-*.json"))[:-30]:
        old.unlink(missing_ok=True)
    return p
