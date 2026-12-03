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
            handle.write(line + "\n")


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


def _database_recent(limit: int, filters: dict[str, str], offset: int) -> list[dict[str, Any]]:
    """Run a parameterized Postgres query; filter values never enter SQL text."""
    actor = filters.get("actor", "")
    action = filters.get("action", "")
    target = filters.get("target", "")
    outcome = filters.get("outcome", "")
    since = float(filters["since"]) if filters.get("since") else None
    until = float(filters["until"]) if filters.get("until") else None
    sql = """
        SELECT at, actor, action, target, outcome, correlation_id, method, path, status, address
        FROM audit_log
        WHERE (%s = '' OR actor ILIKE %s)
          AND (%s = '' OR action ILIKE %s)
          AND (%s = '' OR path ILIKE %s)
          AND (%s = '' OR outcome ILIKE %s)
          AND (%s::double precision IS NULL OR at >= %s)
          AND (%s::double precision IS NULL OR at <= %s)
        ORDER BY id DESC LIMIT %s OFFSET %s
    """
    params = (
        actor, f"%{actor}%", action, f"%{action}%", target, f"%{target}%",
        outcome, f"%{outcome}%", since, since, until, until, limit, max(0, offset),
    )
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute(sql, params)
        rows = cursor.fetchall()
    return [dict(zip(FIELDS, row, strict=True)) for row in rows]


def _filter_text(rows: list[dict[str, Any]], key: str, value: str) -> list[dict[str, Any]]:
    needle = value.casefold()
    if not needle:
        return rows
    return [row for row in rows if needle in str(row.get(key, "")).casefold()]


def _filter_time(rows: list[dict[str, Any]], key: str, value: str, lower: bool) -> list[dict[str, Any]]:
    if not value:
        return rows
    bound = float(value)
    return [row for row in rows if row["at"] >= bound] if lower else [row for row in rows if row["at"] <= bound]


def _file_recent(limit: int, filters: dict[str, str], offset: int) -> list[dict[str, Any]]:
    """Filter the bounded file-backed history and apply offset pagination."""
    rows = list(reversed(_file_entries(100000)))
    for key in ("actor", "action", "target", "outcome"):
        rows = _filter_text(rows, key, filters.get(key, ""))
    rows = _filter_time(rows, "since", filters.get("since", ""), True)
    rows = _filter_time(rows, "until", filters.get("until", ""), False)
    return rows[max(0, offset):max(0, offset) + limit]


def recent(limit: int, filters: dict[str, str] | None = None, offset: int = 0) -> list[dict[str, Any]]:
    """Return newest-first events with optional exact-field and time-range filters."""
    allowed = {"actor", "action", "target", "outcome", "since", "until"}
    selected = {key: value for key, value in (filters or {}).items() if key in allowed and value}
    if db.use_database():
        return _database_recent(limit, selected, offset)
    return _file_recent(limit, selected, offset)
