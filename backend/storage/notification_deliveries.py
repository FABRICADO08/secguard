"""Durable notification delivery queue backed by Postgres or the local JSON store."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from backend.storage import db, scans


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 5
    base_delay_seconds: int = 60


@dataclass(frozen=True)
class DeliveryOutcome:
    success: bool = False
    error_type: str = ""
    suppressed: bool = False


@dataclass(frozen=True)
class EnqueueRequest:
    event_type: str
    channel: str
    idempotency_key: str
    dedupe_scope: str
    message: dict[str, Any]
    dedupe_window_minutes: int


_lock = threading.Lock()
_COLUMNS = (
    "id", "event_type", "channel", "idempotency_key", "dedupe_scope",
    "message", "status", "attempts", "next_attempt_at", "last_error",
    "created_at", "updated_at",
)


def _path() -> Path:
    return scans.APPLICATIONS_DIR.parent / "notification_deliveries.json"


def _init_schema(connection) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS notification_deliveries (
                id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                channel TEXT NOT NULL,
                idempotency_key TEXT NOT NULL UNIQUE,
                dedupe_scope TEXT NOT NULL,
                message JSONB NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TIMESTAMPTZ NOT NULL,
                last_error TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            )
            """
        )
        cursor.execute(
            """
            CREATE INDEX IF NOT EXISTS notification_deliveries_due
            ON notification_deliveries (status, next_attempt_at, created_at)
            """
        )
        cursor.execute(
            """
            CREATE INDEX IF NOT EXISTS notification_deliveries_dedupe
            ON notification_deliveries (dedupe_scope, created_at)
            """
        )


def _read_file() -> list[dict[str, Any]]:
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else []


def _write_file(rows: list[dict[str, Any]]) -> None:
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(rows[-5000:], indent=2, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def _pending_row(request: EnqueueRequest, current: datetime) -> dict[str, Any]:
    return {
        "id": uuid4().hex,
        "event_type": request.event_type,
        "channel": request.channel,
        "idempotency_key": request.idempotency_key,
        "dedupe_scope": request.dedupe_scope,
        "message": request.message,
        "status": "pending",
        "attempts": 0,
        "next_attempt_at": current.isoformat(),
        "last_error": "",
        "created_at": current.isoformat(),
        "updated_at": current.isoformat(),
    }


def _enqueue_database(request: EnqueueRequest, row: dict[str, Any], cutoff: datetime) -> bool:
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (request.dedupe_scope,))
        cursor.execute(
            "SELECT id FROM notification_deliveries WHERE idempotency_key = %s",
            (request.idempotency_key,),
        )
        if cursor.fetchone():
            return False
        cursor.execute(
            "SELECT id FROM notification_deliveries WHERE dedupe_scope = %s AND created_at >= %s LIMIT 1",
            (request.dedupe_scope, cutoff),
        )
        if cursor.fetchone():
            return False
        cursor.execute(
            """
            INSERT INTO notification_deliveries
            (id, event_type, channel, idempotency_key, dedupe_scope, message, status,
             attempts, next_attempt_at, last_error, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            tuple(row[column] for column in _COLUMNS),
        )
    return True


def _enqueue_file(request: EnqueueRequest, row: dict[str, Any], cutoff: datetime) -> bool:
    with _lock:
        rows = _read_file()
        duplicate = any(
            item.get("idempotency_key") == request.idempotency_key
            or (
                item.get("dedupe_scope") == request.dedupe_scope
                and str(item.get("created_at") or "") >= cutoff.isoformat()
            )
            for item in rows
        )
        if duplicate:
            return False
        rows.append(row)
        _write_file(rows)
    return True


def enqueue(request: EnqueueRequest, now: datetime | None = None) -> bool:
    """Insert once and suppress matching events inside the configured window."""
    current = now or datetime.now(timezone.utc)
    cutoff = current - timedelta(minutes=request.dedupe_window_minutes)
    row = _pending_row(request, current)
    if db.use_database():
        return _enqueue_database(request, row, cutoff)
    return _enqueue_file(request, row, cutoff)


def _record_from_row(values) -> dict[str, Any]:
    row = dict(zip(_COLUMNS, values))
    row["message"] = db._as_dict(row.get("message"))
    return row


def _claim_database(limit: int, current: datetime, stale_before: datetime) -> list[dict[str, Any]]:
    claimed = []
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute(
            """
            UPDATE notification_deliveries
            SET status = 'retry', next_attempt_at = %s, updated_at = %s
            WHERE status = 'sending' AND updated_at < %s
            """,
            (current, current, stale_before),
        )
        cursor.execute(
            """
            SELECT id FROM notification_deliveries
            WHERE status IN ('pending', 'retry') AND next_attempt_at <= %s
            ORDER BY created_at LIMIT %s FOR UPDATE SKIP LOCKED
            """,
            (current, limit),
        )
        identifiers = [str(row[0]) for row in cursor.fetchall()]
        for identifier in identifiers:
            cursor.execute(
                "UPDATE notification_deliveries SET status = 'sending', attempts = attempts + 1, updated_at = %s WHERE id = %s",
                (current, identifier),
            )
            cursor.execute(
                "SELECT id, event_type, channel, idempotency_key, dedupe_scope, message, status, attempts, next_attempt_at, last_error, created_at, updated_at FROM notification_deliveries WHERE id = %s",
                (identifier,),
            )
            values = cursor.fetchone()
            if values:
                claimed.append(_record_from_row(values))
    return claimed


def _claim_file_row(
    row: dict[str, Any],
    current: datetime,
    stale_before: datetime,
) -> bool:
    updated = datetime.fromisoformat(str(row.get("updated_at") or current.isoformat()))
    if row.get("status") == "sending" and updated < stale_before:
        row["status"] = "retry"
        row["next_attempt_at"] = current.isoformat()
    if row.get("status") not in {"pending", "retry"}:
        return False
    due_at = datetime.fromisoformat(str(row.get("next_attempt_at") or current.isoformat()))
    if due_at > current:
        return False
    row["status"] = "sending"
    row["attempts"] = int(row.get("attempts") or 0) + 1
    row["updated_at"] = current.isoformat()
    return True


def _claim_file(limit: int, current: datetime, stale_before: datetime) -> list[dict[str, Any]]:
    with _lock:
        rows = _read_file()
        claimed = []
        for row in rows:
            if _claim_file_row(row, current, stale_before):
                claimed.append(dict(row))
            if len(claimed) >= limit:
                break
        _write_file(rows)
    return claimed


def claim_due(limit: int = 100, now: datetime | None = None) -> list[dict[str, Any]]:
    """Claim due rows atomically so concurrent workers do not send the same item."""
    current = now or datetime.now(timezone.utc)
    stale_before = current - timedelta(minutes=15)
    if db.use_database():
        return _claim_database(limit, current, stale_before)
    return _claim_file(limit, current, stale_before)


def _finished_status(attempts: int, success: bool, suppressed: bool, max_attempts: int) -> str:
    if suppressed:
        return "suppressed"
    if success:
        return "sent"
    return "dead" if attempts >= max_attempts else "retry"


def _finish_values(attempts: int, outcome: DeliveryOutcome, policy: RetryPolicy, current: datetime) -> dict[str, Any]:
    status = _finished_status(
        attempts, outcome.success, outcome.suppressed, policy.max_attempts
    )
    delay = min(3600, max(1, policy.base_delay_seconds) * (2 ** max(attempts - 1, 0)))
    return {
        "status": status,
        "attempts": attempts,
        "next_attempt_at": current + timedelta(seconds=delay),
        "last_error": "" if outcome.success or outcome.suppressed else outcome.error_type,
        "updated_at": current,
    }


def _finish_database(
    identifier: str, outcome: DeliveryOutcome, policy: RetryPolicy, current: datetime
) -> dict[str, Any] | None:
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute(
            "SELECT attempts FROM notification_deliveries WHERE id = %s",
            (identifier,),
        )
        found = cursor.fetchone()
        if not found:
            return None
        values = _finish_values(int(found[0]), outcome, policy, current)
        cursor.execute(
            """
            UPDATE notification_deliveries
            SET status = %s, attempts = %s, next_attempt_at = %s,
                last_error = %s, updated_at = %s
            WHERE id = %s
            """,
            (
                values["status"], values["attempts"], values["next_attempt_at"],
                values["last_error"], values["updated_at"], identifier,
            ),
        )
        cursor.execute(
            "SELECT id, event_type, channel, idempotency_key, dedupe_scope, message, status, attempts, next_attempt_at, last_error, created_at, updated_at FROM notification_deliveries WHERE id = %s",
            (identifier,),
        )
        record = cursor.fetchone()
    return _record_from_row(record) if record else None


def _finish_file(
    identifier: str, outcome: DeliveryOutcome, policy: RetryPolicy, current: datetime
) -> dict[str, Any] | None:
    with _lock:
        rows = _read_file()
        result = None
        for row in rows:
            if row.get("id") != identifier:
                continue
            values = _finish_values(int(row.get("attempts") or 0), outcome, policy, current)
            row.update(values)
            row["next_attempt_at"] = values["next_attempt_at"].isoformat()
            row["updated_at"] = values["updated_at"].isoformat()
            result = dict(row)
            break
        _write_file(rows)
    return result


def finish(
    identifier: str,
    outcome: DeliveryOutcome,
    policy: RetryPolicy | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Record delivery and schedule bounded exponential retry or dead-letter."""
    current = now or datetime.now(timezone.utc)
    retry_policy = policy or RetryPolicy()
    if db.use_database():
        return _finish_database(identifier, outcome, retry_policy, current)
    return _finish_file(identifier, outcome, retry_policy, current)


def defer(identifier: str, seconds: int = 60, now: datetime | None = None) -> None:
    """Release a claimed row without consuming a delivery attempt."""
    current = now or datetime.now(timezone.utc)
    next_attempt = current + timedelta(seconds=max(1, seconds))
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE notification_deliveries
                SET status = 'retry', next_attempt_at = %s, updated_at = %s
                WHERE id = %s AND status = 'sending'
                """,
                (next_attempt, current, identifier),
            )
        return
    with _lock:
        rows = _read_file()
        for row in rows:
            if row.get("id") == identifier and row.get("status") == "sending":
                row["status"] = "retry"
                row["next_attempt_at"] = next_attempt.isoformat()
                row["updated_at"] = current.isoformat()
                break
        _write_file(rows)


def recent(limit: int = 50) -> list[dict[str, Any]]:
    """Return delivery metadata without message bodies or channel credentials."""
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, event_type, channel, status, attempts, next_attempt_at,
                       last_error, created_at, updated_at, message->>'title'
                FROM notification_deliveries
                ORDER BY created_at DESC LIMIT %s
                """,
                (limit,),
            )
            rows = cursor.fetchall()
        return [
            {
                "id": row[0], "event_type": row[1], "channel": row[2], "status": row[3],
                "attempts": row[4], "next_attempt_at": row[5].isoformat() if row[5] else None,
                "last_error": row[6], "created_at": row[7].isoformat() if row[7] else None,
                "updated_at": row[8].isoformat() if row[8] else None, "title": row[9],
            }
            for row in rows
        ]
    with _lock:
        rows = list(reversed(_read_file()))[:limit]
    return [
        {key: row.get(key) for key in (
            "id", "event_type", "channel", "status", "attempts",
            "next_attempt_at", "last_error", "created_at", "updated_at",
        )} | {"title": (row.get("message") or {}).get("title", "")}
        for row in rows
    ]
