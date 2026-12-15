"""Standalone durable worker for URL discovery jobs."""

from __future__ import annotations

import logging
import os
import signal
import threading
import time
import uuid

from backend.config import observability, settings
from backend.discovery.fingerprint import validate_url
from backend.security.targets import BlockedTargetError, assert_target_allowed
from backend.storage import jobs

LOG = logging.getLogger("secguard.jobs")


def _integer_setting(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default
    return value if minimum <= value <= maximum else default


def _heartbeat(job_id: str, worker_id: str, lease_seconds: int, stop: threading.Event) -> None:
    interval = max(5, lease_seconds // 3)
    while not stop.wait(interval):
        try:
            jobs.heartbeat(
                job_id,
                worker_id,
                lease_seconds=lease_seconds,
                progress={"stage": "url_discovery"},
            )
        except jobs.JobLeaseLost:
            return
        except Exception as error:
            LOG.warning(
                "Background job heartbeat failed",
                extra={"job_id": job_id, "job_type": "scan_worker", "job_status": "heartbeat_error", "error_type": type(error).__name__},
            )


def _discover(app, compatibility, job: dict):
    from backend.route_discovery import _discover_application

    payload = job.get("payload") or {}
    url = validate_url(payload.get("url", ""))
    assert_target_allowed(url)
    origin_request_id = str(payload.get("origin_request_id") or job["id"])
    with app.test_request_context("/", headers={"X-Request-ID": origin_request_id}):
        observability._start_request()
        return _discover_application(url, compatibility)


def _terminal_event(state: str) -> str:
    return {
        "completed": "completed",
        "partial": "partial",
        "cancelled": "cancelled",
        "failed": "failed",
    }.get(state, "failed")


def _persist_outcome(job: dict, worker_id: str, response):
    payload = response.get_json(silent=True) or {}
    status_code = int(response.status_code)
    if status_code >= 500 or status_code == 429:
        return jobs.fail(
            job["id"], worker_id, "url_discovery_transient_error", retryable=True
        )
    if status_code >= 400:
        return jobs.finish(
            job["id"],
            worker_id,
            "failed",
            {"error_code": str(payload.get("reason") or "url_discovery_rejected")[:80]},
        )

    application_id = str(payload.get("application_id") or "")
    if not application_id:
        return jobs.fail(
            job["id"], worker_id, "url_discovery_result_missing", retryable=True
        )
    outcome = (
        "partial"
        if response.headers.get("X-SecGuard-Scan-Outcome") == "partial"
        else "completed"
    )
    return jobs.finish(
        job["id"],
        worker_id,
        outcome,
        {"application_id": application_id, "scan_status": outcome},
    )


def run_once(
    app,
    compatibility,
    worker_id: str,
    *,
    lease_seconds: int = 120,
    global_limit: int = 4,
    per_target_limit: int = 1,
) -> bool:
    """Claim and execute one job; return False when the queue is empty or capped."""
    job = jobs.claim(
        worker_id,
        lease_seconds=lease_seconds,
        global_limit=global_limit,
        per_target_limit=per_target_limit,
    )
    if job is None:
        return False

    origin_request_id = str((job.get("payload") or {}).get("origin_request_id") or "")
    started = time.monotonic()
    observability.record_background_job_event(
        "scan_worker", "started", job_id=job["id"], origin_request_id=origin_request_id
    )
    stop = threading.Event()
    heartbeat_thread = threading.Thread(
        target=_heartbeat,
        args=(job["id"], worker_id, lease_seconds, stop),
        name=f"secguard-heartbeat-{job['id'][:8]}",
        daemon=True,
    )
    heartbeat_thread.start()

    terminal = None
    try:
        if job.get("kind") != "url_discovery":
            terminal = jobs.fail(
                job["id"], worker_id, "unsupported_job_kind", retryable=False
            )
        else:
            response = _discover(app, compatibility, job)
            if isinstance(response, tuple):
                response = response[0]
            terminal = _persist_outcome(job, worker_id, response)
    except jobs.JobLeaseLost:
        LOG.warning(
            "Background job lease was lost",
            extra={"job_id": job["id"], "job_type": "scan_worker", "job_status": "lease_lost"},
        )
        return True
    except (ValueError, BlockedTargetError) as error:
        LOG.warning(
            "Background job target rejected",
            extra={"job_id": job["id"], "job_type": "scan_worker", "job_status": "target_rejected", "error_type": type(error).__name__},
        )
        try:
            terminal = jobs.fail(
                job["id"], worker_id, "invalid_job_target", retryable=False
            )
        except jobs.JobLeaseLost:
            return True
    except Exception as error:
        LOG.error(
            "Background job handler failed (error_type=%s)",
            type(error).__name__,
            extra={"job_id": job["id"], "job_type": "scan_worker", "job_status": "handler_error"},
        )
        try:
            terminal = jobs.fail(
                job["id"],
                worker_id,
                f"handler_{type(error).__name__}",
                retryable=True,
            )
        except jobs.JobLeaseLost:
            return True
    finally:
        stop.set()
        heartbeat_thread.join(timeout=2)

    if terminal:
        event = "retried" if terminal["state"] == "retry_wait" else _terminal_event(terminal["state"])
        observability.record_background_job_event(
            "scan_worker",
            event,
            duration_ms=min(86_400_000, int((time.monotonic() - started) * 1000)),
            job_id=job["id"],
            origin_request_id=origin_request_id,
        )
    return True


def run_forever(
    app,
    compatibility,
    worker_id: str,
    stop_event: threading.Event | None = None,
) -> None:
    """Poll PostgreSQL durably; recover abandoned leases before claiming new work."""
    stop = stop_event or threading.Event()
    lease_seconds = _integer_setting("SECGUARD_JOB_LEASE_SECONDS", 120, 15, 3600)
    global_limit = _integer_setting("SECGUARD_JOB_GLOBAL_LIMIT", 4, 1, 64)
    per_target_limit = _integer_setting(
        "SECGUARD_JOB_PER_TARGET_LIMIT", 1, 1, global_limit
    )
    poll_seconds = _integer_setting("SECGUARD_JOB_POLL_SECONDS", 3, 1, 30)

    while not stop.is_set():
        try:
            jobs.recover_expired(limit=100)
            did_work = run_once(
                app,
                compatibility,
                worker_id,
                lease_seconds=lease_seconds,
                global_limit=global_limit,
                per_target_limit=per_target_limit,
            )
        except Exception:
            LOG.exception("Background worker loop failed")
            did_work = False
        if not did_work:
            stop.wait(poll_seconds)


def main() -> None:
    if not settings.DATABASE_URL:
        raise SystemExit("The durable scan worker requires POSTGRES_URL or DATABASE_URL.")
    from backend.app import app, compatibility

    worker_id = os.environ.get("SECGUARD_JOB_WORKER_ID", "").strip()
    if not worker_id:
        worker_id = f"secguard-worker-{uuid.uuid4().hex[:12]}"
    stop = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())
    LOG.info(
        "Starting durable scan worker",
        extra={"job_type": "scan_worker", "job_status": "worker_start"},
    )
    run_forever(app, compatibility, worker_id, stop)


if __name__ == "__main__":
    main()
