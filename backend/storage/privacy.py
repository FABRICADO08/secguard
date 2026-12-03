"""Durable privacy deletion and legal-hold register."""
from __future__ import annotations

import json
import os
from contextlib import contextmanager
import threading
import time
from typing import Any

from backend.storage import db, scans

REGISTER = scans.ROOT / "data" / "privacy" / "deletion-register.jsonl"
_LOCK = threading.RLock()


@contextmanager
def application_lock(application_id: str):
    """Serialize deletion and legal-hold changes across threads and Postgres workers."""
    lock_key = f"secguard-privacy:{application_id}"
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_lock(hashtextextended(%s, 0))", (lock_key,))
            try:
                yield
            finally:
                cursor.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))", (lock_key,))
        return
    with _LOCK:
        yield


def _holds_path():
    return REGISTER.with_name("legal-holds.json")


def _init_schema(connection) -> None:
    with connection.cursor() as cursor:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS privacy_deletion_events (
                id BIGSERIAL PRIMARY KEY,
                request_id TEXT NOT NULL,
                application_id TEXT NOT NULL,
                event TEXT NOT NULL,
                actor TEXT NOT NULL,
                at DOUBLE PRECISION NOT NULL,
                details JSONB NOT NULL DEFAULT '{}'::jsonb
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS privacy_legal_holds (
                hold_id TEXT PRIMARY KEY,
                application_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at DOUBLE PRECISION NOT NULL,
                released_by TEXT,
                released_at DOUBLE PRECISION
            )
        """)
        cursor.execute("""
            CREATE OR REPLACE FUNCTION privacy_deletion_events_append_only() RETURNS trigger AS $privacy$
            BEGIN
                RAISE EXCEPTION 'privacy_deletion_events is append-only';
            END
            $privacy$ LANGUAGE plpgsql
        """)
        cursor.execute("""
            DO $privacy$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_trigger
                    WHERE tgname = 'privacy_deletion_events_append_only'
                      AND tgrelid = 'privacy_deletion_events'::regclass
                ) THEN
                    CREATE TRIGGER privacy_deletion_events_append_only BEFORE UPDATE OR DELETE ON privacy_deletion_events
                    FOR EACH ROW EXECUTE FUNCTION privacy_deletion_events_append_only();
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM pg_trigger
                    WHERE tgname = 'privacy_deletion_events_no_truncate'
                      AND tgrelid = 'privacy_deletion_events'::regclass
                ) THEN
                    CREATE TRIGGER privacy_deletion_events_no_truncate BEFORE TRUNCATE ON privacy_deletion_events
                    FOR EACH STATEMENT EXECUTE FUNCTION privacy_deletion_events_append_only();
                END IF;
            END
            $privacy$
        """)


def _read_events() -> list[dict[str, Any]]:
    if not REGISTER.exists():
        return []
    events = []
    with REGISTER.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise RuntimeError(f"Privacy deletion register is corrupt at line {line_number}.") from error
            if not isinstance(event, dict) or not {"request_id", "application_id", "event", "actor", "at"} <= event.keys():
                raise RuntimeError(f"Privacy deletion register has an invalid record at line {line_number}.")
            events.append(event)
    return events


def _read_holds() -> list[dict[str, Any]]:
    path = _holds_path()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise RuntimeError("Privacy legal-hold register is corrupt; deletion is blocked.") from error
    if not isinstance(data, list):
        raise RuntimeError("Privacy legal-hold register has an invalid structure; deletion is blocked.")
    return data


def _write_holds(holds: list[dict[str, Any]]) -> None:
    path = _holds_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        handle.write(json.dumps(holds, indent=2, ensure_ascii=False))
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def record_event(request_id: str, application_id: str, event: str, actor: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    row = {"request_id": request_id, "application_id": application_id, "event": event,
           "actor": actor, "at": time.time(), "details": details or {}}
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO privacy_deletion_events (request_id, application_id, event, actor, at, details) VALUES (%s, %s, %s, %s, %s, %s::jsonb)",
                (request_id, application_id, event, actor, row["at"], json.dumps(row["details"], sort_keys=True)),
            )
        return row
    with _LOCK:
        REGISTER.parent.mkdir(parents=True, exist_ok=True)
        with REGISTER.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    return row


def events(request_id: str | None = None) -> list[dict[str, Any]]:
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            if request_id:
                cursor.execute("SELECT request_id, application_id, event, actor, at, details FROM privacy_deletion_events WHERE request_id = %s ORDER BY id", (request_id,))
            else:
                cursor.execute("SELECT request_id, application_id, event, actor, at, details FROM privacy_deletion_events ORDER BY id")
            rows = cursor.fetchall()
        return [{"request_id": row[0], "application_id": row[1], "event": row[2], "actor": row[3], "at": row[4],
                 "details": db._as_dict(row[5])} for row in rows]
    with _LOCK:
        rows = _read_events()
    return [row for row in rows if request_id is None or row.get("request_id") == request_id]


def latest_event(request_id: str) -> dict[str, Any] | None:
    rows = events(request_id)
    return rows[-1] if rows else None


def _create_hold_unlocked(hold_id: str, application_id: str, reason: str, actor: str) -> None:
    now = time.time()
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("SELECT 1 FROM privacy_legal_holds WHERE hold_id = %s", (hold_id,))
            if cursor.fetchone():
                raise ValueError("Legal hold ID already exists.")
            cursor.execute(
                "INSERT INTO privacy_legal_holds (hold_id, application_id, reason, created_by, created_at) VALUES (%s, %s, %s, %s, %s)",
                (hold_id, application_id, reason, actor, now),
            )
        return
    with _LOCK:
        holds = _read_holds()
        if any(item["hold_id"] == hold_id for item in holds):
            raise ValueError("Legal hold ID already exists.")
        holds.append({"hold_id": hold_id, "application_id": application_id, "reason": reason,
                      "created_by": actor, "created_at": now, "released_at": None})
        _write_holds(holds)


def active_hold(application_id: str) -> dict[str, Any] | None:
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT hold_id, reason, created_by, created_at FROM privacy_legal_holds WHERE application_id = %s AND released_at IS NULL ORDER BY created_at DESC LIMIT 1",
                (application_id,),
            )
            row = cursor.fetchone()
        return {"hold_id": row[0], "reason": row[1], "created_by": row[2], "created_at": row[3]} if row else None
    with _LOCK:
        holds = _read_holds()
    return next((item for item in reversed(holds) if item["application_id"] == application_id and item.get("released_at") is None), None)


def _release_hold_unlocked(hold_id: str, actor: str) -> bool:
    now = time.time()
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("UPDATE privacy_legal_holds SET released_by = %s, released_at = %s WHERE hold_id = %s AND released_at IS NULL", (actor, now, hold_id))
            return cursor.rowcount > 0
    with _LOCK:
        holds = _read_holds()
        for item in holds:
            if item["hold_id"] == hold_id and item.get("released_at") is None:
                item["released_by"] = actor
                item["released_at"] = now
                _write_holds(holds)
                return True
    return False



def create_hold(hold_id: str, application_id: str, reason: str, actor: str) -> None:
    with application_lock(application_id):
        _create_hold_unlocked(hold_id, application_id, reason, actor)


def release_hold(hold_id: str, actor: str) -> bool:
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("SELECT application_id FROM privacy_legal_holds WHERE hold_id = %s", (hold_id,))
            row = cursor.fetchone()
        if not row:
            return False
        application_id = row[0]
    else:
        hold = next((item for item in _read_holds() if item.get("hold_id") == hold_id), None)
        if not hold:
            return False
        application_id = hold.get("application_id", "")
    with application_lock(application_id):
        return _release_hold_unlocked(hold_id, actor)
