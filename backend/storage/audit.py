"""Append-only, structured audit events with Postgres and JSONL backends."""
from __future__ import annotations

import json
import threading
from collections import deque
from typing import Any

from backend.storage import db, scans

AUDIT_FILE = scans.ROOT / "data" / "audit" / "audit.jsonl"
FIELDS = ("at", "actor", "action", "target", "outcome", "correlation_id", "method", "path", "status", "address")
_LOCK = threading.Lock()


def _init_schema(connection) -> None:
    with connection.cursor() as cursor:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id BIGSERIAL PRIMARY KEY,
                at DOUBLE PRECISION NOT NULL,
                actor TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                status INTEGER NOT NULL,
                address TEXT NOT NULL
            )
        """)
        # Forward-compatible migration for databases created by earlier releases.
        cursor.execute("ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT 'request'")
        cursor.execute("ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS target TEXT NOT NULL DEFAULT ''")
        cursor.execute("ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT 'unknown'")
        cursor.execute("ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS correlation_id TEXT NOT NULL DEFAULT ''")
        cursor.execute("""
            CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'audit_log is append-only';
            END
            $$ LANGUAGE plpgsql
        """)
        cursor.execute("""
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'audit_log_append_only') THEN
                    CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
                    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
                END IF;
            END
            $$
        """)


def _normalise(entry: dict[str, Any]) -> dict[str, Any]:
    row = dict(entry)
    row.setdefault("action", row.get("method", "request"))
    row.setdefault("target", row.get("path", ""))
    row.setdefault("outcome", "success" if int(row.get("status", 500)) < 400 else "failure")
    row.setdefault("correlation_id", "")
    return {name: row.get(name, "") for name in FIELDS}


def record(entry: dict[str, Any]) -> None:
    row = _normalise(entry)
    values = tuple(row[name] for name in FIELDS)
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(
                """INSERT INTO audit_log
                (at, actor, action, target, outcome, correlation_id, method, path, status, address)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                values,
            )
        return
    line = json.dumps(row, sort_keys=True)
    with _LOCK:
        AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_FILE.open("a", encoding="utf-8") as handle:
            handle.write(line + "\\n")


def _parse(line: str) -> dict[str, Any] | None:
    try:
        entry = json.loads(line)
    except json.JSONDecodeError:
        return None
    if isinstance(entry, dict) and {"at", "actor", "method", "path", "status", "address"} <= entry.keys():
        return _normalise(entry)
    return None


def _file_entries(limit: int) -> list[dict[str, Any]]:
    if not AUDIT_FILE.exists():
        return []
    entries: deque[dict[str, Any]] = deque(maxlen=limit)
    with AUDIT_FILE.open(encoding="utf-8") as handle:
        for line in handle:
            entry = _parse(line)
            if entry is not None:
                entries.append(entry)
    return list(entries)


def recent(limit: int, filters: dict[str, str] | None = None, offset: int = 0) -> list[dict[str, Any]]:
    """Return newest-first events, applying exact server-side filters."""
    filters = filters or {}
    allowed = {"actor", "action", "target", "outcome", "since", "until"}
    filters = {key: value for key, value in filters.items() if key in allowed and value}
    if db.use_database():
        clauses, params = [], []
        for key, value in filters.items():
            if key in {"since", "until"}:
                clauses.append("at >= %s" if key == "since" else "at <= %s")
                params.append(float(value))
                continue
            column = "path" if key == "target" else key
            clauses.append(f"{column} ILIKE %s")
            params.append(f"%{value}%")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(
                f"SELECT at, actor, action, target, outcome, correlation_id, method, path, status, address FROM audit_log{where} ORDER BY id DESC LIMIT %s OFFSET %s",
                (*params, limit, max(0, offset)),
            )
            rows = cursor.fetchall()
        return [dict(zip(FIELDS, row, strict=True)) for row in rows]
    rows = list(reversed(_file_entries(100000)))
    for key, value in filters.items():
        if key in {"since", "until"}:
            bound = float(value)
            rows = [row for row in rows if (row["at"] >= bound if key == "since" else row["at"] <= bound)]
        else:
            rows = [row for row in rows if value.casefold() in str(row.get(key, "")).casefold()]
    return rows[max(0, offset):max(0, offset) + limit]
