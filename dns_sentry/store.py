"""SQLite event log. Writes are buffered so that DNS answers never wait for the disk."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path


class Store:
    def __init__(self, path: str | Path):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._pending: list[tuple] = []
        with self._lock, self._db:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS events (ts REAL, client TEXT, domain TEXT,"
                " action TEXT, category TEXT, detail TEXT)"
            )
            self._db.execute("CREATE INDEX IF NOT EXISTS events_ts ON events (ts)")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS totals (day TEXT PRIMARY KEY, queries INTEGER)"
            )
        self._queries = 0

    def count_query(self) -> None:
        self._queries += 1

    def add(self, client: str, domain: str, action: str, category: str, detail: str = "") -> None:
        self._pending.append((time.time(), client, domain, action, category, detail))

    def flush(self) -> None:
        rows, self._pending = self._pending, []
        queries, self._queries = self._queries, 0
        with self._lock, self._db:
            self._db.executemany("INSERT INTO events VALUES (?,?,?,?,?,?)", rows)
            if queries:
                self._db.execute(
                    "INSERT INTO totals VALUES (date('now','localtime'), ?) ON CONFLICT(day)"
                    " DO UPDATE SET queries = queries + excluded.queries",
                    (queries,),
                )

    def prune(self, days: int) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM events WHERE ts < ?", (time.time() - days * 86400,))

    def today(self) -> dict:
        self.flush()
        midnight = time.mktime((*time.localtime()[:3], 0, 0, 0, 0, 0, -1))
        with self._lock:
            total = self._db.execute(
                "SELECT queries FROM totals WHERE day = date('now','localtime')"
            ).fetchone()
            categories = self._db.execute(
                "SELECT category, COUNT(*) FROM events WHERE ts >= ? AND action = 'block'"
                " GROUP BY category ORDER BY 2 DESC", (midnight,)
            ).fetchall()
            top = self._db.execute(
                "SELECT domain, COUNT(*) FROM events WHERE ts >= ? AND action = 'block'"
                " GROUP BY domain ORDER BY 2 DESC, 1 LIMIT 5", (midnight,)
            ).fetchall()
        return {"queries": total[0] if total else 0, "blocked": dict(categories), "top": top}

    def recent(self, limit: int = 10) -> list[tuple]:
        self.flush()
        with self._lock:
            return self._db.execute(
                "SELECT ts, client, domain, action, category FROM events"
                " WHERE action != 'allow' ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()

    def close(self) -> None:
        self.flush()
        self._db.close()
