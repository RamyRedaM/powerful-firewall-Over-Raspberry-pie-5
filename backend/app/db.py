"""SQLite access with forward-only migrations.

One connection guarded by a lock is plenty for a single-appliance workload
and avoids "database is locked" surprises. WAL mode keeps readers fast and
reduces SSD write amplification.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path


class DB:
    def __init__(self, path: Path, migrations_dir: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.migrate(migrations_dir)

    def migrate(self, mdir: Path) -> None:
        with self.lock:
            self.conn.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, applied_at REAL)")
            done = {r[0] for r in self.conn.execute("SELECT version FROM schema_version")}
            for f in sorted(mdir.glob("*.sql")):
                ver = int(f.name.split("_", 1)[0])
                if ver in done:
                    continue
                self.conn.execute("BEGIN")
                try:
                    for stmt in _split_sql(f.read_text()):
                        self.conn.execute(stmt)
                    self.conn.execute("INSERT INTO schema_version VALUES (?, ?)", (ver, time.time()))
                    self.conn.execute("COMMIT")
                except Exception:
                    self.conn.execute("ROLLBACK")
                    raise

    # ---- helpers ----
    def q(self, sql: str, args: tuple | list = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def one(self, sql: str, args: tuple | list = ()) -> dict | None:
        with self.lock:
            r = self.conn.execute(sql, args).fetchone()
            return dict(r) if r else None

    def x(self, sql: str, args: tuple | list = ()) -> int:
        with self.lock:
            cur = self.conn.execute(sql, args)
            return cur.lastrowid if cur.lastrowid else cur.rowcount

    def many(self, sql: str, rows: list) -> None:
        with self.lock:
            self.conn.execute("BEGIN")
            try:
                self.conn.executemany(sql, rows)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    def tx(self):
        return _Tx(self)

    # ---- settings ----
    def get_setting(self, key: str, default=None):
        r = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(r["value"]) if r else default

    def set_setting(self, key: str, value) -> None:
        self.x("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, json.dumps(value)))

    def event(self, level: str, category: str, message: str, device_id: str | None = None, data: dict | None = None):
        self.x("INSERT INTO events(ts,level,category,message,device_id,data) VALUES(?,?,?,?,?,?)",
               (time.time(), level, category, message, device_id, json.dumps(data or {})))

    def audit(self, username, ip, action, target=None, old=None, new=None, result="ok"):
        self.x("INSERT INTO audit_log(ts,username,ip,action,target,old_value,new_value,result) VALUES(?,?,?,?,?,?,?,?)",
               (time.time(), username, ip, action, target,
                json.dumps(old) if old is not None else None,
                json.dumps(new) if new is not None else None, result))


class _Tx:
    def __init__(self, db: DB):
        self.db = db

    def __enter__(self):
        self.db.lock.acquire()
        self.db.conn.execute("BEGIN")
        return self.db.conn

    def __exit__(self, et, ev, tb):
        try:
            self.db.conn.execute("ROLLBACK" if et else "COMMIT")
        finally:
            self.db.lock.release()
        return False


def _split_sql(text: str) -> list[str]:
    """Split a migration into statements (no semicolons inside our string literals)."""
    lines = [ln for ln in text.splitlines() if not ln.strip().startswith("--")]
    out, buf = [], []
    for ln in lines:
        buf.append(ln)
        if ln.rstrip().endswith(";"):
            stmt = "\n".join(buf).strip()
            if stmt and not stmt.upper().startswith("PRAGMA"):
                out.append(stmt)
            buf = []
    return out
