"""SQLite persistence for investigations + request history (stdlib sqlite3)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading

_SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY, title TEXT, kind TEXT, status TEXT, target TEXT,
    created TEXT, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS history (
    id TEXT PRIMARY KEY, at TEXT, method TEXT, url TEXT, status TEXT, ms INTEGER, data TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: str | None = None):
        self.path = path or os.environ.get("MYRIAD_DB", "data/myriad.db")
        self._lock = threading.Lock()
        if self.path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # investigations -------------------------------------------------
    def save_investigation(self, inv: dict) -> dict:
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO investigations VALUES (?,?,?,?,?,?,?)",
                (inv["id"], inv.get("title", ""), inv.get("kind", ""), inv.get("status", ""),
                 inv.get("target", ""), inv.get("created", ""), json.dumps(inv)))
            self.conn.commit()
        return inv

    def get_investigation(self, inv_id: str) -> dict | None:
        row = self.conn.execute("SELECT data FROM investigations WHERE id=?", (inv_id,)).fetchone()
        return json.loads(row["data"]) if row else None

    def list_investigations(self) -> list[dict]:
        rows = self.conn.execute("SELECT data FROM investigations ORDER BY created").fetchall()
        return [json.loads(r["data"]) for r in rows]

    def delete_investigation(self, inv_id: str) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM investigations WHERE id=?", (inv_id,))
            self.conn.commit()
        return cur.rowcount > 0

    # history --------------------------------------------------------
    def add_history(self, entry: dict) -> dict:
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO history VALUES (?,?,?,?,?,?,?)",
                              (entry["id"], entry.get("at", ""), entry.get("method", ""),
                               entry.get("url", ""), str(entry.get("status", "")), int(entry.get("ms", 0)),
                               json.dumps(entry)))
            self.conn.commit()
        return entry

    def list_history(self, limit: int = 100) -> list[dict]:
        rows = self.conn.execute("SELECT data FROM history ORDER BY at DESC LIMIT ?", (limit,)).fetchall()
        return [json.loads(r["data"]) for r in rows]
