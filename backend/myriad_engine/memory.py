"""Investigation memory + change monitoring (Phase 4).

Memory: project-scoped, SQLite-backed (reuses Store DB, new tables):
- known endpoints (with first/last seen, schema fingerprints)
- verified schemas, auth patterns, architecture facts
- failures (what was tried, what failed, why)
- unresolved questions
Incremental investigations consult memory; when a source fingerprint changes,
stale facts are invalidated (labelled, not silently deleted).

Monitoring: opt-in snapshots. compare_snapshot() diffs two investigations
(endpoints, schemas, auth, tools) into a reproducible change report.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading

_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory_facts (
    project TEXT, key TEXT, kind TEXT, label TEXT, value TEXT, source TEXT, updated TEXT,
    PRIMARY KEY (project, key)
);
CREATE TABLE IF NOT EXISTS memory_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT, what TEXT, error TEXT, at TEXT
);
CREATE TABLE IF NOT EXISTS memory_questions (
    project TEXT, question TEXT, status TEXT, at TEXT, PRIMARY KEY (project, question)
);
"""


class Memory:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # facts ------------------------------------------------------------
    def remember(self, project: str, key: str, kind: str, value, label="Observed", source="") -> dict:
        import datetime
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        val = json.dumps(value, default=str)
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO memory_facts VALUES (?,?,?,?,?,?,?)",
                (project, key, kind, label, val, source, now))
            self.conn.commit()
        return {"project": project, "key": key, "kind": kind, "label": label, "value": value, "source": source, "updated": now}

    def recall(self, project: str, kind: str | None = None) -> list[dict]:
        q = "SELECT * FROM memory_facts WHERE project=?"
        args: list = [project]
        if kind:
            q += " AND kind=?"; args.append(kind)
        rows = self.conn.execute(q + " ORDER BY kind, key", args).fetchall()
        out = []
        for r in rows:
            try:
                v = json.loads(r["value"])
            except Exception:
                v = r["value"]
            out.append({"key": r["key"], "kind": r["kind"], "label": r["label"], "value": v,
                        "source": r["source"], "updated": r["updated"]})
        return out

    def forget(self, project: str, key: str) -> bool:
        with self._lock:
            cur = self.conn.execute("DELETE FROM memory_facts WHERE project=? AND key=?", (project, key))
            self.conn.commit()
        return cur.rowcount > 0

    def absorb_investigation(self, project: str, inv: dict) -> dict:
        """Fold an investigation's verified facts into memory. Returns counts + invalidations."""
        absorbed, invalidated = 0, []
        for e in inv.get("endpoints") or []:
            if e.get("evidence") not in ("Observed", "Inferred"):
                continue
            key = f"endpoint:{e.get('method')} {e.get('path')}"
            fp = hashlib.sha256(json.dumps(e.get("resSchema"), sort_keys=True, default=str).encode()).hexdigest()[:12]
            existing = self.recall(project, "endpoint")
            prev = next((f for f in existing if f["key"] == key), None)
            if prev and isinstance(prev["value"], dict) and prev["value"].get("schema_fp") != fp:
                invalidated.append({"key": key, "reason": "schema fingerprint changed since last investigation",
                                    "label": "Inferred"})
            self.remember(project, key, "endpoint",
                          {"status": e.get("status"), "schema_fp": fp, "auth": e.get("auth") or [],
                           "pagination": e.get("pagination") or []},
                          label=e.get("evidence", "Observed"), source=inv.get("id", ""))
            absorbed += 1
        code = (inv.get("artifacts") or {}).get("codebase") or {}
        if code.get("frameworks"):
            self.remember(project, "architecture:frameworks", "architecture", code["frameworks"],
                          label="Inferred", source=inv.get("id", ""))
            absorbed += 1
        if code.get("auth_architecture", {}).get("present"):
            self.remember(project, "auth:present", "auth", code["auth_architecture"].get("calls_sample") or True,
                          label="Inferred", source=inv.get("id", ""))
            absorbed += 1
        report = (inv.get("artifacts") or {}).get("agent_report") or inv.get("agent_report") or {}
        for t in report.get("tools") or []:
            self.remember(project, f"tool:{t['name']}", "tool",
                          {"input_schema_fp": hashlib.sha256(json.dumps(t.get("inputSchema"), sort_keys=True, default=str).encode()).hexdigest()[:12]},
                          label="Observed", source=inv.get("id", ""))
            absorbed += 1
        return {"project": project, "absorbed": absorbed, "invalidated": invalidated}

    # failures / questions ---------------------------------------------
    def record_failure(self, project: str, what: str, error: str) -> None:
        import datetime
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._lock:
            self.conn.execute("INSERT INTO memory_failures (project, what, error, at) VALUES (?,?,?,?)",
                              (project, what, str(error)[:500], now))
            self.conn.commit()

    def failures(self, project: str) -> list[dict]:
        rows = self.conn.execute("SELECT what, error, at FROM memory_failures WHERE project=? ORDER BY at DESC LIMIT 20", (project,)).fetchall()
        return [dict(r) for r in rows]

    def ask_question(self, project: str, question: str) -> None:
        import datetime
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO memory_questions VALUES (?,?,?,?)",
                              (project, question, "open", now))
            self.conn.commit()

    def open_questions(self, project: str) -> list[dict]:
        rows = self.conn.execute("SELECT question, status, at FROM memory_questions WHERE project=? AND status='open'", (project,)).fetchall()
        return [dict(r) for r in rows]

    def resolve_question(self, project: str, question: str) -> bool:
        with self._lock:
            cur = self.conn.execute("UPDATE memory_questions SET status='resolved' WHERE project=? AND question=?", (project, question))
            self.conn.commit()
        return cur.rowcount > 0


def _schema_fp(e: dict) -> str:
    return hashlib.sha256(json.dumps(e.get("resSchema"), sort_keys=True, default=str).encode()).hexdigest()[:12]


def compare_snapshot(old: dict, new: dict) -> dict:
    """Reproducible change report between two investigations (monitoring core)."""
    def keymap(inv):
        return {(e.get("method"), e.get("path")): e for e in inv.get("endpoints") or []}

    a, b = keymap(old), keymap(new)
    added = [f"{m} {p}" for m, p in sorted(b.keys() - a.keys())]
    removed = [f"{m} {p}" for m, p in sorted(a.keys() - b.keys())]
    changed_schemas, changed_auth, changed_status = [], [], []
    for k in sorted(a.keys() & b.keys()):
        if _schema_fp(a[k]) != _schema_fp(b[k]):
            changed_schemas.append(f"{k[0]} {k[1]}")
        if (a[k].get("auth") or []) != (b[k].get("auth") or []):
            changed_auth.append({"endpoint": f"{k[0]} {k[1]}", "was": a[k].get("auth"), "now": b[k].get("auth")})
        if a[k].get("status") != b[k].get("status"):
            changed_status.append({"endpoint": f"{k[0]} {k[1]}", "was": a[k].get("status"), "now": b[k].get("status")})
    # MCP tools diff
    def tools(inv):
        rep = (inv.get("artifacts") or {}).get("agent_report") or inv.get("agent_report") or {}
        return {t.get("name") for t in rep.get("tools") or []}

    ta, tb = tools(old), tools(new)
    # architecture diff
    ca = (old.get("artifacts") or {}).get("codebase") or {}
    cb = (new.get("artifacts") or {}).get("codebase") or {}
    report = {
        "old": old.get("title"), "new": new.get("title"),
        "added_endpoints": added, "removed_endpoints": removed,
        "changed_schemas": changed_schemas, "changed_auth": changed_auth, "changed_status": changed_status,
        "mcp_tools": {"added": sorted(tb - ta), "removed": sorted(ta - tb)},
        "architecture": {
            "frameworks_added": sorted(set(cb.get("frameworks") or []) - set(ca.get("frameworks") or [])),
            "frameworks_removed": sorted(set(ca.get("frameworks") or []) - set(cb.get("frameworks") or [])),
            "routes_before": len(ca.get("routes") or []), "routes_after": len(cb.get("routes") or []),
        },
        "labels": "Endpoint/tool presence diffs are Observed within each snapshot; cross-snapshot absence means 'not in newer evidence', not proof of removal from the live system.",
    }
    report["fingerprint"] = hashlib.sha256(json.dumps(report, sort_keys=True, default=str).encode()).hexdigest()[:16]
    return report
