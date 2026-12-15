"""Durable PostgreSQL job queue primitives for long-running SecGuard work.

The database is the source of truth. Claims are serialized with a transaction
advisory lock, then use SKIP LOCKED so multiple workers cannot claim one job.
No in-memory queue or process-local lease is used.
"""
from __future__ import annotations

import json
import uuid
from typing import Any

from backend.storage import db

_MAX_PAYLOAD_BYTES = 64 * 1024
_STATES = {"queued", "running", "retry_wait", "cancel_requested", "completed", "partial", "failed", "cancelled"}
_CLAIM_LOCK = 0x5EC6A40


class JobQueueError(RuntimeError):
    """Base error for invalid or unavailable queue operations."""


class JobNotFound(JobQueueError):
    """The requested job does not exist."""


class JobLeaseLost(JobQueueError):
    """The caller no longer owns the job lease."""


def _init_schema(connection) -> None:
    with connection.cursor() as cursor:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_jobs (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                target_key TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                payload JSONB NOT NULL,
                state TEXT NOT NULL CHECK (state IN (
                    'queued','running','retry_wait','cancel_requested',
                    'completed','partial','failed','cancelled'
                )),
                attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 10),
                available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                lease_owner TEXT,
                lease_until TIMESTAMPTZ,
                heartbeat_at TIMESTAMPTZ,
                progress JSONB NOT NULL DEFAULT '{}'::jsonb,
                result JSONB,
                error_code TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                started_at TIMESTAMPTZ,
                finished_at TIMESTAMPTZ,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (kind, idempotency_key)
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS scan_jobs_claim ON scan_jobs (state, available_at, created_at)")
        cursor.execute("CREATE INDEX IF NOT EXISTS scan_jobs_target_active ON scan_jobs (target_key, state)")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_job_events (
                id BIGSERIAL PRIMARY KEY,
                job_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
                event TEXT NOT NULL,
                metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS scan_job_events_job ON scan_job_events (job_id, id)")


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _decode(row) -> dict[str, Any] | None:
    if row is None:
        return None
    keys = (
        "id", "kind", "target_key", "idempotency_key", "payload", "state",
        "attempts", "max_attempts", "available_at", "lease_owner", "lease_until",
        "heartbeat_at", "progress", "result", "error_code", "created_at",
        "started_at", "finished_at", "updated_at",
    )
    item = dict(zip(keys, row))
    for key in ("payload", "progress", "result"):
        value = item.get(key)
        if isinstance(value, str):
            try:
                item[key] = json.loads(value)
            except ValueError:
                item[key] = {}
    return item




def _bounded_text(value: object, label: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ValueError(f"{label} must be a non-empty string of at most {maximum} characters")
    return value.strip()


def _validate_payload(payload: object) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    if len(_json(payload).encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        raise ValueError("payload exceeds the 64 KiB queue limit; store a bounded reference instead")
    return payload


def _validate_max_attempts(value: object) -> int:
    if type(value) is not int or not 1 <= value <= 10:
        raise ValueError("max_attempts must be between 1 and 10")
    return value


def _validate_claim_options(
    worker_id: object, lease_seconds: object, global_limit: object, per_target_limit: object
) -> str:
    identifier = _bounded_text(worker_id, "worker_id", 120)
    _validate_lease_seconds(lease_seconds)
    if type(global_limit) is not int or not 1 <= global_limit <= 64:
        raise ValueError("global_limit must be between 1 and 64")
    if type(per_target_limit) is not int or not 1 <= per_target_limit <= global_limit:
        raise ValueError("per_target_limit must be between 1 and global_limit")
    return identifier


def _validate_lease_seconds(value: object) -> int:
    if type(value) is not int or not 15 <= value <= 3600:
        raise ValueError("lease_seconds must be between 15 and 3600")
    return value


def _validate_progress_stage(stage: object) -> None:
    if not isinstance(stage, str) or len(stage) > 80:
        raise ValueError("progress stage must be a short, safe label")
    if any(not (char.isalnum() or char in "._- ") for char in stage):
        raise ValueError("progress stage must be a short, safe label")


def _validate_progress_counter(progress: dict[str, Any], key: str) -> None:
    value = progress.get(key)
    if value is not None and (type(value) is not int or not 0 <= value <= 1_000_000_000):
        raise ValueError(f"progress {key} must be a non-negative bounded integer")


def _validate_progress_shape(progress: object) -> dict[str, Any]:
    if not isinstance(progress, dict) or set(progress) - {"stage", "completed", "total"}:
        raise ValueError("progress may contain only stage, completed and total")
    return progress


def _validate_progress_counters(progress: dict[str, Any]) -> None:
    _validate_progress_counter(progress, "completed")
    _validate_progress_counter(progress, "total")


def _validate_progress_size(progress: dict[str, Any]) -> None:
    if len(_json(progress).encode("utf-8")) > 1024:
        raise ValueError("progress must be no larger than 1 KiB")


def _validate_progress(progress: object) -> dict[str, Any]:
    value = _validate_progress_shape(progress)
    _validate_progress_stage(value.get("stage", ""))
    _validate_progress_counters(value)
    _validate_progress_size(value)
    return value


def _persist_queued_job(connection, job: dict[str, Any]):
    with connection.cursor() as cursor:
        cursor.execute("""
            INSERT INTO scan_jobs (id, kind, target_key, idempotency_key, payload, state, max_attempts)
            VALUES (%s, %s, %s, %s, %s, 'queued', %s)
            ON CONFLICT (kind, idempotency_key) DO NOTHING
            RETURNING *
        """, (
            job["id"], job["kind"], job["target_key"], job["idempotency_key"],
            _json(job["payload"]), job["max_attempts"],
        ))
        return cursor.fetchone()


def _record_enqueue(connection, job: dict[str, Any]) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO scan_job_events (job_id, event, metadata) VALUES (%s, 'enqueued', %s)",
            (job["id"], _json({"kind": job["kind"]})),
        )


def _existing_job(connection, kind, idempotency_key):
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT * FROM scan_jobs WHERE kind = %s AND idempotency_key = %s",
            (kind, idempotency_key),
        )
        return _decode(cursor.fetchone())


def enqueue(kind: str, target_key: str, idempotency_key: str, payload: dict[str, Any],
            max_attempts: int = 3) -> dict[str, Any]:
    """Insert once; repeated idempotency keys return the original job."""
    kind = _bounded_text(kind, "kind", 80)
    target_key = _bounded_text(target_key, "target_key", 240)
    idempotency_key = _bounded_text(idempotency_key, "idempotency_key", 200)
    payload = _validate_payload(payload)
    max_attempts = _validate_max_attempts(max_attempts)
    job = {
        "id": str(uuid.uuid4()),
        "kind": kind,
        "target_key": target_key,
        "idempotency_key": idempotency_key,
        "payload": payload,
        "max_attempts": max_attempts,
    }
    with db._connection(init=_init_schema) as connection:
        row = _persist_queued_job(connection, job)
        if row is not None:
            _record_enqueue(connection, job)
            return _decode(row)
        return _existing_job(connection, kind, idempotency_key)
def _active_job_count(cursor):
    cursor.execute("SELECT COUNT(*) FROM scan_jobs WHERE state IN ('running','cancel_requested')")
    return int(cursor.fetchone()[0])


def _next_claimable_job(cursor, per_target_limit):
    cursor.execute("""
        SELECT j.id FROM scan_jobs j
        WHERE j.state IN ('queued','retry_wait') AND j.available_at <= NOW()
          AND (SELECT COUNT(*) FROM scan_jobs active
               WHERE active.target_key = j.target_key
                 AND active.state IN ('running','cancel_requested')) < %s
        ORDER BY j.created_at, j.id
        LIMIT 1 FOR UPDATE SKIP LOCKED
    """, (per_target_limit,))
    candidate = cursor.fetchone()
    return candidate[0] if candidate else None


def _start_claim(cursor, job_id, worker_id, lease_seconds):
    cursor.execute("""
        UPDATE scan_jobs
        SET state = 'running', attempts = attempts + 1, lease_owner = %s,
            lease_until = NOW() + (%s * INTERVAL '1 second'),
            heartbeat_at = NOW(), started_at = COALESCE(started_at, NOW()),
            updated_at = NOW()
        WHERE id = %s
        RETURNING *
    """, (worker_id, lease_seconds, job_id))
    row = cursor.fetchone()
    cursor.execute(
        "INSERT INTO scan_job_events (job_id, event, metadata) VALUES (%s, 'started', %s)",
        (job_id, _json({"worker_id": worker_id})),
    )
    return _decode(row)


def claim(worker_id: str, lease_seconds: int = 120, global_limit: int = 4,
          per_target_limit: int = 1) -> dict[str, Any] | None:
    """Atomically claim the oldest eligible job while enforcing concurrency caps."""
    worker_id = _validate_claim_options(worker_id, lease_seconds, global_limit, per_target_limit)
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", (_CLAIM_LOCK,))
        if _active_job_count(cursor) >= global_limit:
            return None
        job_id = _next_claimable_job(cursor, per_target_limit)
        if job_id is None:
            return None
        return _start_claim(cursor, job_id, worker_id, lease_seconds)
def _renew_lease(job_id, worker_id, lease_seconds, progress):
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("""
            UPDATE scan_jobs SET
                lease_until = NOW() + (%s * INTERVAL '1 second'),
                heartbeat_at = NOW(), progress = %s, updated_at = NOW()
            WHERE id = %s AND lease_owner = %s AND state IN ('running','cancel_requested')
            RETURNING *
        """, (lease_seconds, _json(progress), job_id, worker_id))
        row = cursor.fetchone()
    if row is None:
        raise JobLeaseLost("job lease is no longer owned by this worker")
    return _decode(row)


def heartbeat(job_id: str, worker_id: str, lease_seconds: int = 120,
              progress: dict[str, Any] | None = None) -> dict[str, Any]:
    """Renew an owned lease and publish bounded progress metadata."""
    worker_id = _bounded_text(worker_id, "worker_id", 120)
    _validate_lease_seconds(lease_seconds)
    progress = _validate_progress(progress)
    return _renew_lease(job_id, worker_id, lease_seconds, progress)
def finish(job_id: str, worker_id: str, state: str, result: dict[str, Any] | None = None) -> dict[str, Any]:
    """Persist a terminal outcome only for the worker holding the lease."""
    worker_id = _bounded_text(worker_id, "worker_id", 120)
    if state not in {"completed", "partial", "failed", "cancelled"}:
        raise ValueError("state must be a terminal job state")
    if result is not None and (not isinstance(result, dict) or len(_json(result).encode("utf-8")) > _MAX_PAYLOAD_BYTES):
        raise ValueError("result must be an object no larger than 64 KiB")
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("""
            UPDATE scan_jobs SET state = CASE
                WHEN state = 'cancel_requested' THEN 'cancelled' ELSE %s END,
                result = %s, lease_owner = NULL, lease_until = NULL,
                finished_at = NOW(), updated_at = NOW()
            WHERE id = %s AND lease_owner = %s AND state IN ('running','cancel_requested')
            RETURNING *
        """, (state, _json(result) if result is not None else None, job_id, worker_id))
        row = cursor.fetchone()
        if row is None:
            raise JobLeaseLost("job lease is no longer owned by this worker")
        item = _decode(row)
        cursor.execute(
            "INSERT INTO scan_job_events (job_id, event, metadata) VALUES (%s, %s, %s)",
            (job_id, item["state"], _json({"worker_id": worker_id})),
        )
        return item


def fail(job_id: str, worker_id: str, error_code: str, retryable: bool = True,
         backoff_seconds: int = 30) -> dict[str, Any]:
    """Retry with bounded exponential backoff, or move to terminal failure."""
    worker_id = _bounded_text(worker_id, "worker_id", 120)
    safe_code = "".join(ch for ch in str(error_code) if ch.isalnum() or ch in "._-")[:80] or "worker_error"
    if type(backoff_seconds) is not int or not 1 <= backoff_seconds <= 3600:
        raise ValueError("backoff_seconds must be between 1 and 3600")
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("""
            UPDATE scan_jobs SET
                state = CASE WHEN state = 'cancel_requested' THEN 'cancelled'
                    WHEN %s AND attempts < max_attempts THEN 'retry_wait' ELSE 'failed' END,
                available_at = CASE WHEN %s AND attempts < max_attempts
                    THEN NOW() + (LEAST(%s * POWER(2, GREATEST(attempts - 1, 0)), 3600) * INTERVAL '1 second')
                    ELSE available_at END,
                error_code = %s, lease_owner = NULL, lease_until = NULL,
                finished_at = CASE WHEN state = 'cancel_requested' OR NOT (%s AND attempts < max_attempts)
                    THEN NOW() ELSE NULL END, updated_at = NOW()
            WHERE id = %s AND lease_owner = %s AND state IN ('running','cancel_requested')
            RETURNING *
        """, (retryable, retryable, backoff_seconds, safe_code, retryable, job_id, worker_id))
        row = cursor.fetchone()
        if row is None:
            raise JobLeaseLost("job lease is no longer owned by this worker")
        item = _decode(row)
        cursor.execute(
            "INSERT INTO scan_job_events (job_id, event, metadata) VALUES (%s, %s, %s)",
            (job_id, item["state"], _json({"error_code": safe_code, "attempt": item["attempts"]})),
        )
        return item


def cancel(job_id: str) -> dict[str, Any]:
    """Cancel queued work immediately or ask a running worker to stop cooperatively."""
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("""
            UPDATE scan_jobs SET
                state = CASE WHEN state IN ('queued','retry_wait') THEN 'cancelled'
                    WHEN state = 'running' THEN 'cancel_requested' ELSE state END,
                finished_at = CASE WHEN state IN ('queued','retry_wait') THEN NOW() ELSE finished_at END,
                updated_at = NOW()
            WHERE id = %s AND state IN ('queued','retry_wait','running')
            RETURNING *
        """, (job_id,))
        row = cursor.fetchone()
        if row is None:
            cursor.execute("SELECT * FROM scan_jobs WHERE id = %s", (job_id,))
            row = cursor.fetchone()
        if row is None:
            raise JobNotFound(job_id)
        item = _decode(row)
        if item["state"] in {"cancelled", "cancel_requested"}:
            cursor.execute(
                "INSERT INTO scan_job_events (job_id, event, metadata) VALUES (%s, %s, '{}'::jsonb)",
                (job_id, item["state"]),
            )
        return item


def recover_expired(limit: int = 100) -> int:
    """Recover abandoned leases after worker/process loss."""
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("""
            WITH expired AS (
                SELECT id FROM scan_jobs
                WHERE state IN ('running','cancel_requested') AND lease_until < NOW()
                ORDER BY lease_until LIMIT %s FOR UPDATE SKIP LOCKED
            )
            UPDATE scan_jobs j SET
                state = CASE WHEN j.state = 'cancel_requested' THEN 'cancelled'
                    WHEN j.attempts < j.max_attempts THEN 'retry_wait' ELSE 'failed' END,
                available_at = CASE WHEN j.state = 'cancel_requested' THEN j.available_at
                    ELSE NOW() + (LEAST(30 * POWER(2, GREATEST(j.attempts - 1, 0)), 3600) * INTERVAL '1 second') END,
                error_code = CASE WHEN j.state = 'cancel_requested' THEN j.error_code ELSE 'worker_lease_expired' END,
                lease_owner = NULL, lease_until = NULL,
                finished_at = CASE WHEN j.state = 'cancel_requested' OR j.attempts >= j.max_attempts THEN NOW() ELSE NULL END,
                updated_at = NOW()
            FROM expired WHERE j.id = expired.id
            RETURNING j.id, j.state
        """, (limit,))
        rows = cursor.fetchall()
        for job_id, state in rows:
            cursor.execute(
                "INSERT INTO scan_job_events (job_id, event, metadata) VALUES (%s, %s, '{\"reason\":\"lease_expired\"}'::jsonb)",
                (job_id, state),
            )
        return len(rows)


def get(job_id: str, include_events: bool = False) -> dict[str, Any]:
    """Read job status; event metadata is safe, allow-listed lifecycle data only."""
    with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("SELECT * FROM scan_jobs WHERE id = %s", (job_id,))
        item = _decode(cursor.fetchone())
        if item is None:
            raise JobNotFound(job_id)
        if include_events:
            cursor.execute(
                "SELECT event, metadata, created_at FROM scan_job_events WHERE job_id = %s ORDER BY id",
                (job_id,),
            )
            item["events"] = [
                {"event": row[0], "metadata": db._as_dict(row[1]), "created_at": row[2]}
                for row in cursor.fetchall()
            ]
        return item
