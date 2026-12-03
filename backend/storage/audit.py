"""Append-only, filterable audit history for security and business actions."""

from __future__ import annotations

import json
import threading
from collections import deque
from typing import Any

from backend.storage import db, scans

AUDIT_FILE = scans.ROOT / "data" / "audit" / "audit.jsonl"
FIELDS = ("at", "actor", "action", "target", "method", "path", "status", "outcome", "address", "request_id", "metadata")
LEGACY_FIELDS = ("at", "actor", "method", "path", "status", "address")
_LOCK = threading.Lock()


def _normalise(entry: dict[str, Any]) -> dict[str, Any]:
    """Add versioned event fields while keeping older JSONL rows readable."""
    event = {name: ("" if name == "address" else entry.get(name)) for name in LEGACY_FIELDS}
    event.update({
        "action": entry.get("action") or f"{entry.get('method', 'UNKNOWN').lower()}.{entry.get('path', 'unknown').strip('/').replace('/', '.')}",
        "target": entry.get("target") or entry.get("path") or "",
        "outcome": entry.get("outcome") or ("success" if int(entry.get("status", 0)) < 400 else "failure"),
        "request_id": entry.get("request_id") or "",
        "metadata": entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {},
    })
    return event


def _create_audit_table(cursor) -> None:
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_log (
            id BIGSERIAL PRIMARY KEY,
            at DOUBLE PRECISION NOT NULL,
            actor TEXT NOT NULL,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            status INTEGER NOT NULL,
            address TEXT NOT NULL,
            action TEXT NOT NULL DEFAULT '',
            target TEXT NOT NULL DEFAULT '',
            outcome TEXT NOT NULL DEFAULT '',
            request_id TEXT NOT NULL DEFAULT '',
            metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        )
        """
    )


def _add_audit_columns(cursor) -> None:
    statements = (
        "ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS target TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS request_id TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb",
    )
    for statement in statements:
        cursor.execute(statement)


def _install_append_only_triggers(cursor) -> None:
    cursor.execute(
        """
        CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'audit_log is append-only';
        END
        $$ LANGUAGE plpgsql
        """
    )
    cursor.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_trigger
                WHERE tgname = 'audit_log_append_only'
                  AND tgrelid = 'audit_log'::regclass
            ) THEN
                CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
                FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM pg_trigger
                WHERE tgname = 'audit_log_no_truncate'
                  AND tgrelid = 'audit_log'::regclass
            ) THEN
                CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
                FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();
            END IF;
        END
        $$
        """
    )


def _init_schema(connection) -> None:
    with connection.cursor() as cursor:
        _create_audit_table(cursor)
        _add_audit_columns(cursor)
        _install_append_only_triggers(cursor)


def record(entry: dict[str, Any]) -> None:
    event = _normalise(entry)
    values = tuple(json.dumps(event[name], sort_keys=True) if name == "metadata" else event[name] for name in FIELDS)
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO audit_log
                    (at, actor, action, target, method, path, status, outcome, address, request_id, metadata)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                """,
                values,
            )
        return
    line = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    with _LOCK:
        AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_FILE.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def _parse(line: str) -> dict[str, Any] | None:
    try:
        entry = json.loads(line)
    except json.JSONDecodeError:
        return None
    if isinstance(entry, dict) and all(name in entry for name in LEGACY_FIELDS):
        return _normalise(entry)
    return None


def _matches(event: dict[str, Any], filters: dict[str, Any]) -> bool:
    for name in ("actor", "action", "target", "outcome"):
        value = str(filters.get(name) or "").strip().lower()
        if value and value not in str(event.get(name) or "").lower():
            return False
    if filters.get("from_at") is not None and float(event["at"]) < float(filters["from_at"]):
        return False
    if filters.get("to_at") is not None and float(event["at"]) > float(filters["to_at"]):
        return False
    return True


def _file_search(filters: dict[str, Any], limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
    if not AUDIT_FILE.exists():
        return [], 0
    entries: deque[dict[str, Any]] = deque(maxlen=limit + offset)
    total = 0
    with AUDIT_FILE.open(encoding="utf-8") as handle:
        for line in handle:
            event = _parse(line)
            if event is not None and _matches(event, filters):
                total += 1
                entries.append(event)
    ordered = list(reversed(entries))
    return ordered[offset:offset + limit], total


def _sql_filter_params(filters: dict[str, Any]) -> tuple[Any, ...]:
    values = []
    for name in ("actor", "action", "target", "outcome"):
        value = str(filters.get(name) or "").strip().lower()
        values.extend((f"%{value}%" if value else None, f"%{value}%" if value else None))
    from_at, to_at = filters.get("from_at"), filters.get("to_at")
    values.extend((from_at, from_at, to_at, to_at))
    return tuple(values)


def _search_database(filters: dict[str, Any], limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
    params = _sql_filter_params(filters)
    count_sql = """
        SELECT COUNT(*) FROM audit_log
        WHERE (%s::text IS NULL OR LOWER(actor) LIKE %s::text)
          AND (%s::text IS NULL OR LOWER(action) LIKE %s::text)
          AND (%s::text IS NULL OR LOWER(target) LIKE %s::text)
          AND (%s::text IS NULL OR LOWER(outcome) LIKE %s::text)
          AND (%s::double precision IS NULL OR at >= %s::double precision)
          AND (%s::double precision IS NULL OR at <= %s::double precision)
    """
    select_sql = """
        SELECT at, actor, action, target, method, path, status, outcome, address, request_id, metadata
        FROM audit_log
        WHERE (%s::text IS NULL OR LOWER(actor) LIKE %s::text)
          AND (%s::text IS NULL OR LOWER(action) LIKE %s::text)
          AND (%s::text IS NULL OR LOWER(target) LIKE %s::text)
          AND (%s::text IS NULL OR LOWER(outcome) LIKE %s::text)
          AND (%s::double precision IS NULL OR at >= %s::double precision)
          AND (%s::double precision IS NULL OR at <= %s::double precision)
        ORDER BY id DESC LIMIT %s OFFSET %s
    """
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute(count_sql, params)
        total = int(cursor.fetchone()[0])
        cursor.execute(select_sql, params + (limit, offset))
        rows = cursor.fetchall()
    return _events_from_rows(rows), total


def _events_from_rows(rows) -> list[dict[str, Any]]:
    events = []
    for row in rows:
        event = dict(zip(FIELDS, row, strict=True))
        if not isinstance(event.get("metadata"), dict):
            event["metadata"] = db._as_dict(event["metadata"])
        event["address"] = ""  # Legacy database rows may contain IPs; never expose them.
        events.append(event)
    return events


def search(filters: dict[str, Any] | None = None, limit: int = 200, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    """Search newest-first with bounded page size and stable offset pagination."""
    selected = filters or {}
    if not db.use_database():
        return _file_search(selected, limit, offset)
    return _search_database(selected, limit, offset)


def recent(limit: int) -> list[dict[str, Any]]:
    """Return newest audit entries first."""
    return search(limit=limit)[0]
