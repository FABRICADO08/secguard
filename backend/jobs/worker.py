"""Durable PostgreSQL background worker for explicitly registered job handlers."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
import logging
import os
import signal
import socket
import threading
import time
from typing import Any

from backend.config import observability, settings
from backend.storage import db, jobs, findings as finding_store, scans
from backend.tickets.providers import active
from backend.tickets.sync import sync_application

LOG = logging.getLogger(__name__)


class PermanentJobError(RuntimeError):
    """A job cannot succeed by retrying with the same persisted input."""


def _require_integer_range(name: str, value: object, minimum: int, maximum: int) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        if name == "heartbeat_seconds":
            raise ValueError("heartbeat_seconds must be between 1 and half the lease duration")
        if name == "per_target_limit":
            raise ValueError("per_target_limit must be between 1 and global_limit")
        raise ValueError(f"{name} must be between {minimum} and {maximum}")


@dataclass(frozen=True)
class WorkerConfig:
    concurrency: int = 2
    global_limit: int = 4
    per_target_limit: int = 1
    poll_seconds: int = 3
    lease_seconds: int = 120
    heartbeat_seconds: int = 30

    def validate(self) -> None:
        _validate_worker_limits(self)
        _validate_worker_timing(self)

    @classmethod
    def from_settings(cls) -> "WorkerConfig":
        return cls(
            concurrency=settings.BACKGROUND_WORKER_CONCURRENCY,
            global_limit=settings.BACKGROUND_WORKER_GLOBAL_LIMIT,
            per_target_limit=settings.BACKGROUND_WORKER_PER_TARGET_LIMIT,
            poll_seconds=settings.BACKGROUND_WORKER_POLL_SECONDS,
            lease_seconds=settings.BACKGROUND_WORKER_LEASE_SECONDS,
            heartbeat_seconds=settings.BACKGROUND_WORKER_HEARTBEAT_SECONDS,
        )


def _validate_worker_limits(config: WorkerConfig) -> None:
    limits = (
        ("concurrency", config.concurrency, 1, 16),
        ("global_limit", config.global_limit, 1, 64),
        ("poll_seconds", config.poll_seconds, 1, 60),
        ("lease_seconds", config.lease_seconds, 15, 3600),
        ("per_target_limit", config.per_target_limit, 1, config.global_limit),
    )
    for name, value, minimum, maximum in limits:
        _require_integer_range(name, value, minimum, maximum)


def _validate_worker_timing(config: WorkerConfig) -> None:
    _require_integer_range(
        "heartbeat_seconds",
        config.heartbeat_seconds,
        1,
        config.lease_seconds // 2,
    )


@dataclass
class HeartbeatControl:
    job_id: str
    worker_id: str
    lease_seconds: int
    interval_seconds: int
    stop: threading.Event = field(default_factory=threading.Event)
    cancel_requested: threading.Event = field(default_factory=threading.Event)
    lease_lost: threading.Event = field(default_factory=threading.Event)


def _url_discovery_handler(job: dict[str, Any]) -> dict[str, Any]:
    """Run the existing URL discovery pipeline from a durable worker."""
    from backend.app import app, compatibility
    from backend.route_discovery import _discover_application
    from backend.route_jobs import _scan_url
    from backend.security.targets import BlockedTargetError

    payload = job.get("payload") or {}
    try:
        url = _scan_url(payload.get("url"))
    except (ValueError, BlockedTargetError) as error:
        raise PermanentJobError("url_discovery_target_rejected") from error

    request_id = str(payload.get("origin_request_id") or job.get("id") or "")
    with app.test_request_context("/", headers={"X-Request-ID": request_id}):
        observability._start_request()
        response = app.make_response(_discover_application(url, compatibility))

    result = response.get_json(silent=True) or {}
    if response.status_code >= 500 or response.status_code == 429:
        raise RuntimeError("url_discovery_transient_error")
    if response.status_code >= 400:
        raise PermanentJobError("url_discovery_rejected")
    application_id = str(result.get("application_id") or "")
    if not application_id:
        raise RuntimeError("url_discovery_result_missing_application")
    partial = (
        response.headers.get("X-SecGuard-Scan-Outcome") == "partial"
        or result.get("status") == "partial"
        or (result.get("scan") or {}).get("status") == "partial"
    )
    return {
        "application_id": application_id,
        "scan_status": "partial" if partial else "completed",
        "errors": 1 if partial else 0,
    }


def _invoke_url_discovery(url: str, request_id: str):
    from backend.app import app, compatibility
    from backend.route_discovery import _discover_application

    with app.test_request_context("/", headers={"X-Request-ID": request_id}):
        observability._start_request()
        return app.make_response(_discover_application(url, compatibility))


def _url_discovery_is_transient(response) -> bool:
    return response.status_code >= 500 or response.status_code == 429


def _url_discovery_is_partial(response, result: dict[str, Any]) -> bool:
    scan = result.get("scan") or {}
    return (
        response.headers.get("X-SecGuard-Scan-Outcome") == "partial"
        or result.get("status") == "partial"
        or scan.get("status") == "partial"
    )


def _url_discovery_application_id(result: dict[str, Any]) -> str:
    application_id = str(result.get("application_id") or "")
    if not application_id:
        raise RuntimeError("url_discovery_result_missing_application")
    return application_id


def _url_discovery_result(response) -> dict[str, Any]:
    result = response.get_json(silent=True) or {}
    if _url_discovery_is_transient(response):
        raise RuntimeError("url_discovery_transient_error")
    if response.status_code >= 400:
        raise PermanentJobError("url_discovery_rejected")
    application_id = _url_discovery_application_id(result)
    partial = _url_discovery_is_partial(response, result)
    return {
        "application_id": application_id,
        "scan_status": "partial" if partial else "completed",
        "errors": 1 if partial else 0,
    }


def _url_discovery_handler(job: dict[str, Any]) -> dict[str, Any]:
    """Run the existing URL discovery pipeline from a durable worker."""
    from backend.route_jobs import _scan_url
    from backend.security.targets import BlockedTargetError

    payload = job.get("payload") or {}
    try:
        url = _scan_url(payload.get("url"))
    except (ValueError, BlockedTargetError) as error:
        raise PermanentJobError("url_discovery_target_rejected") from error
    request_id = str(payload.get("origin_request_id") or job.get("id") or "")
    return _url_discovery_result(_invoke_url_discovery(url, request_id))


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


JOB_HANDLERS = {"ticket_sync": _ticket_sync_handler, "url_discovery": _url_discovery_handler}


def _job_context(job: dict[str, Any], worker_id: str) -> dict[str, str]:
    payload = job.get("payload") or {}
    return {
        "job_id": str(job.get("id") or ""),
        "job_type": str(job.get("kind") or "unknown"),
        "worker_id": worker_id,
        "origin_request_id": str(payload.get("origin_request_id") or ""),
    }


def _heartbeat_loop(control: HeartbeatControl) -> None:
    while not control.stop.wait(control.interval_seconds):
        try:
            job = jobs.heartbeat(
                control.job_id,
                control.worker_id,
                control.lease_seconds,
                {"stage": "working"},
            )
            if job.get("state") == "cancel_requested":
                control.cancel_requested.set()
        except jobs.JobLeaseLost:
            control.lease_lost.set()
            return
        except Exception as error:
            LOG.warning("Job heartbeat failed (%s).", type(error).__name__)


def _record_terminal_event(
    job: dict[str, Any], outcome: str, started: float, context: dict[str, str]
) -> None:
    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    observability.record_background_job_event(
        str(job.get("kind") or "ticket_sync"),
        outcome,
        duration_ms,
        job_id=context["job_id"],
        origin_request_id=context["origin_request_id"],
    )
    LOG.info(
        "Background job finished.",
        extra={**context, "job_status": outcome, "duration_ms": duration_ms},
    )


def _record_success(
    job: dict[str, Any],
    worker_id: str,
    result: dict[str, Any],
    control: HeartbeatControl,
    started: float,
    context: dict[str, str],
) -> None:
    if control.lease_lost.is_set():
        LOG.warning("Job lease was lost before completion.", extra=context)
        return
    if control.cancel_requested.is_set():
        terminal = jobs.finish(job["id"], worker_id, "cancelled", {"cancelled": True})
    else:
        outcome = result.get("scan_status")
        if outcome not in {"completed", "partial"}:
            outcome = "partial" if result.get("errors", 0) or result.get("dead_lettered", 0) else "completed"
        terminal = jobs.finish(job["id"], worker_id, outcome, result)
    _record_terminal_event(job, terminal["state"], started, context)


def _record_failure(
    job: dict[str, Any],
    worker_id: str,
    error: Exception,
    retryable: bool,
    started: float,
    context: dict[str, str],
) -> None:
    # Persist only a stable classification; never store handler exception text in job metadata.
    error_code = type(error).__name__
    try:
        failed = jobs.fail(job["id"], worker_id, error_code, retryable=retryable)
        outcome = "retried" if failed["state"] == "retry_wait" else failed["state"]
        _record_terminal_event(job, outcome, started, context)
    except jobs.JobLeaseLost:
        LOG.warning("Job failure could not be recorded because the lease was lost.", extra=context)


def _execute_and_persist(
    job: dict[str, Any],
    worker_id: str,
    control: HeartbeatControl,
    started: float,
    context: dict[str, str],
) -> None:
    handler = JOB_HANDLERS.get(str(job.get("kind") or ""))
    if handler is None:
        _record_failure(job, worker_id, PermanentJobError("unsupported_job_kind"), False, started, context)
        return
    try:
        result = handler(job)
    except PermanentJobError as error:
        _record_failure(job, worker_id, error, False, started, context)
    except Exception as error:
        _record_failure(job, worker_id, error, True, started, context)
    else:
        _record_success(job, worker_id, result, control, started, context)


def execute_job(
    job: dict[str, Any],
    worker_id: str,
    lease_seconds: int = 120,
    heartbeat_seconds: int = 30,
) -> None:
    """Run one allow-listed handler and persist its terminal or retry state."""
    started = time.monotonic()
    context = _job_context(job, worker_id)
    control = HeartbeatControl(job["id"], worker_id, lease_seconds, heartbeat_seconds)
    heartbeat = threading.Thread(
        target=_heartbeat_loop,
        args=(control,),
        daemon=True,
        name=f"secguard-heartbeat-{job['id'][:8]}",
    )
    observability.record_background_job_event(
        str(job.get("kind") or "ticket_sync"),
        "started",
        job_id=context["job_id"],
        origin_request_id=context["origin_request_id"],
    )
    LOG.info("Background job started.", extra={**context, "job_status": "running"})
    heartbeat.start()
    try:
        _execute_and_persist(job, worker_id, control, started, context)
    except Exception as error:
        LOG.exception("Worker lifecycle persistence failed (%s).", type(error).__name__, extra=context)
    finally:
        control.stop.set()
        heartbeat.join(timeout=2)


def _worker_id(slot: int) -> str:
    return f"{socket.gethostname()}-{os.getpid()}-{slot}"[:120]


def _active_futures(futures: set[Future]) -> set[Future]:
    return {future for future in futures if not future.done()}


def _available_slot(futures: set[Future], concurrency: int) -> int:
    occupied = {getattr(future, "_secguard_slot", None) for future in futures}
    return next(slot for slot in range(concurrency) if slot not in occupied)


def _claim_next(worker_id: str, config: WorkerConfig) -> dict[str, Any] | None:
    try:
        return jobs.claim(
            worker_id,
            lease_seconds=config.lease_seconds,
            global_limit=config.global_limit,
            per_target_limit=config.per_target_limit,
        )
    except Exception as error:
        LOG.error("Job claim failed (%s).", type(error).__name__)
        return None


def _recover_expired(last_recovery: float) -> float:
    now = time.monotonic()
    if now - last_recovery < 30:
        return last_recovery
    try:
        jobs.recover_expired()
    except Exception as error:
        LOG.warning("Expired job recovery failed (%s).", type(error).__name__)
    return now


def run(stop_event: threading.Event | None = None, config: WorkerConfig | None = None) -> None:
    """Poll the durable queue and execute jobs with bounded local concurrency."""
    if not db.use_database():
        raise RuntimeError("The durable job worker requires PostgreSQL storage.")
    worker_config = config or WorkerConfig.from_settings()
    worker_config.validate()
    stop = stop_event or threading.Event()
    futures: set[Future] = set()
    last_recovery = 0.0
    with ThreadPoolExecutor(
        max_workers=worker_config.concurrency, thread_name_prefix="secguard-job"
    ) as executor:
        while not stop.is_set():
            futures = _active_futures(futures)
            if len(futures) >= worker_config.concurrency:
                stop.wait(0.25)
                continue
            last_recovery = _recover_expired(last_recovery)
            slot = _available_slot(futures, worker_config.concurrency)
            worker_id = _worker_id(slot)
            job = _claim_next(worker_id, worker_config)
            if job is None:
                stop.wait(worker_config.poll_seconds)
                continue
            future = executor.submit(
                execute_job,
                job,
                worker_id,
                worker_config.lease_seconds,
                worker_config.heartbeat_seconds,
            )
            setattr(future, "_secguard_slot", slot)
            futures.add(future)
    for future in futures:
        future.result()


def main() -> None:
    observability.configure_logging()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    run(stop_event=stop)


if __name__ == "__main__":
    main()
