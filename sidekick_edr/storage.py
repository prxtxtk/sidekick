"""Session history in SQLite (replaces the v5.0 JSON file that was rewritten in full on every save)."""
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

from .detection import redact_secrets

_JSON_FIELDS = ("score_log", "anomalies", "active_ports", "ext_conns", "child_history")
_COLUMNS = ("pid", "started", "name", "label", "exe", "tier", "cmdline", "ended", "last_seen",
            "end_reason", "status", "score", "score_label", "score_log", "anomalies", "hash_ok",
            "hash_target", "active_ports", "ext_conns", "children_total", "child_history")

LAST_SEEN_EVERY = 30.0


class SessionStore:
    def __init__(self, db_path: Path, legacy_json: Path = None):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.execute(f"""
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER, started TEXT, name TEXT, label TEXT, exe TEXT, tier INTEGER,
                    cmdline TEXT, ended TEXT, last_seen TEXT, end_reason TEXT, status TEXT,
                    score INTEGER, score_label TEXT, score_log TEXT, anomalies TEXT, hash_ok TEXT,
                    hash_target TEXT, active_ports TEXT, ext_conns TEXT, children_total INTEGER,
                    child_history TEXT, UNIQUE(pid, started))""")
            self._db.execute("CREATE INDEX IF NOT EXISTS ix_started ON sessions(started)")
            self._db.commit()
        if legacy_json is not None:
            self._migrate_json(Path(legacy_json))

    # ── Migration from v5.0 ──
    def _migrate_json(self, path: Path):
        if not path.exists():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return
        for e in data if isinstance(data, list) else []:
            e = dict(e)
            e["cmdline"] = redact_secrets(e.get("cmdline", ""))
            e.setdefault("status", "Ended" if e.get("ended") else "Unknown")
            self._upsert(e)
        try:
            os.replace(path, path.with_name(path.name + ".migrated"))
        except OSError:
            pass

    def _upsert(self, entry: dict):
        row = {c: entry.get(c) for c in _COLUMNS}
        for f in _JSON_FIELDS:
            row[f] = json.dumps(row[f] or [])
        cols = ", ".join(_COLUMNS)
        qs = ", ".join("?" for _ in _COLUMNS)
        upd = ", ".join(f"{c}=excluded.{c}" for c in _COLUMNS if c not in ("pid", "started"))
        with self._lock:
            self._db.execute(
                f"INSERT INTO sessions ({cols}) VALUES ({qs}) ON CONFLICT(pid, started) DO UPDATE SET {upd}",
                [row[c] for c in _COLUMNS])
            self._db.commit()

    def save(self, rec, force: bool = False):
        entry = rec.to_dict()
        now = time.time()
        due = now - rec._last_db_write >= LAST_SEEN_EVERY
        if not force and not due and rec._last_saved_snapshot == entry:
            return
        rec._last_saved_snapshot = entry
        rec._last_db_write = now
        self._upsert(dict(entry, last_seen=datetime.now().isoformat()))

    def close_unclean(self) -> int:
        """Sessions left open by a crash or forced shutdown: close them at their last-seen time."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE sessions SET ended=COALESCE(last_seen, started), status='Ended', "
                "end_reason='Monitoring stopped (Sidekick was not shut down cleanly)' WHERE ended IS NULL")
            self._db.commit()
            return cur.rowcount

    def prune(self, days: int) -> int:
        if not days or days <= 0:
            return 0
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        with self._lock:
            cur = self._db.execute("DELETE FROM sessions WHERE started < ?", (cutoff,))
            self._db.commit()
            return cur.rowcount

    def query(self, search: str = "", tier: int = None, limit: int = 2000) -> list:
        sql = "SELECT * FROM sessions WHERE 1=1"
        args = []
        if tier:
            sql += " AND tier=?"
            args.append(tier)
        if search:
            like = f"%{search.lower()}%"
            sql += (" AND (lower(label) LIKE ? OR lower(name) LIKE ? OR CAST(pid AS TEXT) LIKE ? "
                    "OR lower(end_reason) LIKE ? OR lower(cmdline) LIKE ?)")
            args += [like] * 5
        sql += " ORDER BY started DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for f in _JSON_FIELDS:
                try:
                    d[f] = json.loads(d.get(f) or "[]")
                except ValueError:
                    d[f] = []
            out.append(d)
        return out

    def all_desc(self) -> list:
        return self.query(limit=100000)

    def count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]

    def close(self):
        with self._lock:
            try:
                self._db.close()
            except Exception:
                pass
