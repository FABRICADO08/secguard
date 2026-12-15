"""Durable PostgreSQL job worker.

Run as a separate process with: python -m backend.jobs.worker
"""
from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
import logging
import os
import signal
import socket
import threading
import time
from typing import Any

from backend.config import observability, settings
from backend.config.observability import record_background_job_event
from backend.storage import db, jobs, findings as finding_store, scans
from backend.tickets.providers import active
from backend.tickets.sync import sync_application

LOG = logging.getLogger(__name__)


class PermanentJobError(RuntimeError):
    """A job cannot succeed by retrying with the same persisted input."""


def _ticket_sync_handler(job: dict[str, Any]) -> dict[str, int]:
    payload = job.get("payload") or {}
    application_id = str(payload.get("application_id") or "")
    if not application_id:
        raise PermanentJobError("ticket_sync_application_id_missing")
    if active() is None:
        raise RuntimeError("ticket_provider_unavailable")
    application = scans.load_application(application_id)
    findings = finding_store.load_findings(application_id)
    return sync_application(application, findings)


JOB_HANDLERS = {"ticket_sync": _ticket_sync_handler}


def _job_context(job: dict[str, Any], worker_id: str) -> dict[str, str]:
    payload = job.get("payload") or {}
    return {
        "job_id": str(job.get("id") or ""),
        "job_type": str(job.get("kind") or "unknown"),
        "worker_id": worker_id,
        "origin_request_id": str(payload.get("origin_request_id") or ""),
    }


def _heartbeat_loop(
    job_id: str,
    worker_id: str,
    lease_seconds: int,
    interval_seconds: int,
    stop: threading.Event,
    cancel_requested: threading.Event,
    lease_lost: threading.Event,
) -> None:
    while not stop.wait(interval_seconds):
        try:
            job = jobs.heartbeat(job_id, worker_id, lease_seconds, {"stage": "working"})
            if job.get("state") == "cancel_requested":
                cancel_requested.set()
        except jobs.JobLeaseLost:
            lease_lost.set()
            return
        except Exception as error:
            LOG.warning("Job heartbeat failed (%s).", type(error).__name__)


def _record_terminal_event(job: dict[str, Any], outcome: str, started: float, context: dict[str, str]) -> None:
    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    record_background_job_event(
        str(job.get("kind") or "ticket_sync"), outcome, duration_ms,
        job_id=context["job_id"], origin_request_id=context["origin_request_id"],
    )
    LOG.info(
        "Background job finished.",
        extra={**context, "job_status": outcome, "duration_ms": duration_ms},
    )


def execute_job(
    job: dict[str, Any],
    worker_id: str,
    lease_seconds: int = 120,
    heartbeat_seconds: int = 30,
) -> None:
    """Run one allow-listed handler and persist its terminal or retry state."""
    job_id = str(job["id"])
    context = _job_context(job, worker_id)
    started = time.monotonic()
    stop = threading.Event()
    cancel_requested = threading.Event()
    lease_lost = threading.Event()
    heartbeat = threading.Thread(
        target=_heartbeat_loop,
        args=(job_id, worker_id, lease_seconds, heartbeat_seconds, stop, cancel_requested, lease_lost),
        daemon=True,
    )
    record_background_job_event(
        str(job.get("kind") or "ticket_sync"), "started",
        job_id=context["job_id"], origin_request_id=context["origin_request_id"],
    )
    LOG.info("Background job started.", extra={**context, "job_status": "running"})
    heartbeat.start()
    try:
        handler = JOB_HANDLERS.get(str(job.get("kind") or ""))
        if handler is None:
            raise PermanentJobError("unsupported_job_kind")
        result = handler(job)
        if lease_lost.is_set():
            LOG.warning("Job lease was lost before completion.", extra=context)
            return
        if cancel_requested.is_set():
            terminal = jobs.finish(job_id, worker_id, "cancelled", {"cancelled": True})
            _record_terminal_event(job, terminal["state"], started, context)
            return
        outcome = "partial" if result.get("errors", 0) or result.get("dead_lettered", 0) else "completed"
        jobs.finish(job_id, worker_id, outcome, result)
        _record_terminal_event(job, outcome, started, context)
    except PermanentJobError as error:
        try:
            failed = jobs.fail(job_id, worker_id, type(error).__name__, retryable=False)
            _record_terminal_event(job, failed["state"], started, context)
        except jobs.JobLeaseLost:
            LOG.warning("Permanent job failure could not be recorded because the lease was lost.", extra=context)
    except Exception as error:
        try:
            failed = jobs.fail(job_id, worker_id, type(error).__name__, retryable=True)
            outcome = "retried" if failed["state"] == "retry_wait" else failed["state"]
            _record_terminal_event(job, outcome, started, context)
        except jobs.JobLeaseLost:
            LOG.warning("Job failure could not be recorded because the lease was lost.", extra=context)
        LOG.error("Background job handler failed (%s).", type(error).__name__, extra=context)
    finally:
        stop.set()
        heartbeat.join(timeout=2)


def _worker_id(slot: int) -> str:
    return f"{socket.gethostname()}-{os.getpid()}-{slot}"[:120]


def run(
    stop_event: threading.Event | None = None,
    concurrency: int = 2,
    global_limit: int = 4,
    per_target_limit: int = 1,
    poll_seconds: int = 3,
    lease_seconds: int = 120,
    heartbeat_seconds: int = 30,
) -> None:
    """Poll the durable queue and execute jobs with bounded local concurrency."""
    if not db.use_database():
        raise RuntimeError("The durable job worker requires PostgreSQL storage.")
    if type(concurrency) is not int or not 1 <= concurrency <= 16:
        raise ValueError("concurrency must be between 1 and 16")
    if type(poll_seconds) is not int or not 1 <= poll_seconds <= 60:
        raise ValueError("poll_seconds must be between 1 and 60")
    if type(global_limit) is not int or not 1 <= global_limit <= 64:
        raise ValueError("global_limit must be between 1 and 64")
    if type(per_target_limit) is not int or not 1 <= per_target_limit <= global_limit:
        raise ValueError("per_target_limit must be between 1 and global_limit")
    if type(lease_seconds) is not int or not 15 <= lease_seconds <= 3600:
        raise ValueError("lease_seconds must be between 15 and 3600")
    if type(heartbeat_seconds) is not int or not 1 <= heartbeat_seconds <= lease_seconds // 2:
        raise ValueError("heartbeat_seconds must be between 1 and half the lease duration")
    stop = stop_event or threading.Event()
    futures: set[Future] = set()
    last_recovery = 0.0
    with ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="secguard-job") as executor:
        while not stop.is_set():
            futures = {future for future in futures if not future.done()}
            if len(futures) >= concurrency:
                stop.wait(0.25)
                continue
            if time.monotonic() - last_recovery >= 30:
                try:
                    jobs.recover_expired()
                except Exception as error:
                    LOG.warning("Expired job recovery failed (%s).", type(error).__name__)
                last_recovery = time.monotonic()
            slot = next(index for index in range(concurrency) if all(
                not getattr(future, "_secguard_slot", None) == index for future in futures
            ))
            worker_id = _worker_id(slot)
            try:
                job = jobs.claim(
                    worker_id,
                    lease_seconds=lease_seconds,
                    global_limit=global_limit,
                    per_target_limit=per_target_limit,
                )
            except Exception as error:
                LOG.error("Job claim failed (%s).", type(error).__name__)
                stop.wait(poll_seconds)
                continue
            if job is None:
                stop.wait(poll_seconds)
                continue
            future = executor.submit(execute_job, job, worker_id, lease_seconds, heartbeat_seconds)
            setattr(future, "_secguard_slot", slot)
    for future in futures:
        future.result()


def main() -> None:
    observability.configure_logging()
    logging.basicConfig(level=os.environ.get("SECGUARD_LOG_LEVEL", "INFO"))
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    run(
        stop_event=stop,
        concurrency=getattr(settings, "BACKGROUND_WORKER_CONCURRENCY", 2),
        global_limit=getattr(settings, "BACKGROUND_WORKER_GLOBAL_LIMIT", 4),
        per_target_limit=getattr(settings, "BACKGROUND_WORKER_PER_TARGET_LIMIT", 1),
        poll_seconds=getattr(settings, "BACKGROUND_WORKER_POLL_SECONDS", 3),
        lease_seconds=getattr(settings, "BACKGROUND_WORKER_LEASE_SECONDS", 120),
        heartbeat_seconds=getattr(settings, "BACKGROUND_WORKER_HEARTBEAT_SECONDS", 30),
    )


if __name__ == "__main__":
    main()
