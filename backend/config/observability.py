"""Logging, request IDs and the optional Azure Application Insights exporter."""

from __future__ import annotations

import json
import logging
import re
import sys
import time
import traceback
import uuid
from datetime import UTC, datetime

from flask import g, has_request_context, request

from backend.config import settings

LOG = logging.getLogger("secguard.request")

REQUEST_ID_HEADER = "X-Request-ID"

# Accept a caller's ID only when it is short and plain, so it cannot forge log lines.
_VALID_REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")

_QUIET_PATHS = frozenset({"/api/health", "/api/health/ready"})

_HANDLER_NAME = "secguard"

_SECRET_ASSIGNMENT = re.compile(
    r"""(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret|token|email|e-mail|phone|mobile|user[_-]?id|username|first[_-]?name|last[_-]?name|address)["']?\s*[:=]\s*)(["']?)([^"'\s,;&]+)"""
)
_BEARER_CREDENTIAL = re.compile(r"(?i)(\bauthorization\s*[:=]\s*bearer\s+)[^\s,;]+")
_URL_CREDENTIAL = re.compile(r"(?i)(https?://)[^/@\s:]+:[^/@\s]+@")
_EMAIL_ADDRESS = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")


def _redact_sensitive_text(value: str) -> str:
    """Remove common credential forms before log text reaches local or cloud sinks."""
    value = _BEARER_CREDENTIAL.sub(r"\1[REDACTED]", value)
    value = _SECRET_ASSIGNMENT.sub(r"\1\2[REDACTED]", value)
    value = _EMAIL_ADDRESS.sub("[REDACTED_EMAIL]", value)
    return _URL_CREDENTIAL.sub(r"\1[REDACTED]@", value)


class RedactingFormatter(logging.Formatter):
    """Apply credential redaction to the complete rendered plain-text log line."""

    def format(self, record: logging.LogRecord) -> str:
        return _redact_sensitive_text(super().format(record))



def current_request_id() -> str:
    return getattr(g, "request_id", "") if has_request_context() else ""


class RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = current_request_id()
        return True


class JsonFormatter(logging.Formatter):
    """One JSON object per line: time, level, logger, message, request ID and any extras."""

    EXTRAS = ("method", "path", "status", "duration_ms", "scan_id", "job_id", "job_type", "job_status", "origin_request_id")

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": datetime.fromtimestamp(record.created, tz=UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": _redact_sensitive_text(record.getMessage()),
        }
        if getattr(record, "request_id", ""):
            entry["request_id"] = record.request_id
        entry.update({name: getattr(record, name) for name in self.EXTRAS if hasattr(record, name)})
        if record.exc_info:
            entry["exception"] = record.exc_info[0].__name__
            entry["stack"] = _redact_sensitive_text("".join(traceback.format_exception(*record.exc_info)))
        return json.dumps(entry, default=str)


def _formatter() -> logging.Formatter:
    if settings.LOG_FORMAT == "json":
        return JsonFormatter()
    return RedactingFormatter("%(asctime)s %(levelname)s %(name)s [%(request_id)s] %(message)s")


def configure_logging() -> None:
    """Install SecGuard's root handler once; calling again replaces it."""
    root = logging.getLogger()
    for handler in [handler for handler in root.handlers if handler.get_name() == _HANDLER_NAME]:
        root.removeHandler(handler)

    handler = logging.StreamHandler(sys.stderr)
    handler.set_name(_HANDLER_NAME)
    handler.setFormatter(_formatter())
    handler.addFilter(RequestIdFilter())
    root.addHandler(handler)
    root.setLevel(getattr(logging, settings.LOG_LEVEL, logging.INFO))

    _configure_application_insights()


def _configure_application_insights() -> None:
    if not settings.APPLICATIONINSIGHTS_CONNECTION_STRING:
        return
    try:
        from azure.monitor.opentelemetry import configure_azure_monitor
    except ImportError:
        logging.getLogger(__name__).warning(
            "APPLICATIONINSIGHTS_CONNECTION_STRING is set but azure-monitor-opentelemetry is not installed"
        )
        return
    configure_azure_monitor(connection_string=settings.APPLICATIONINSIGHTS_CONNECTION_STRING)


def _start_request() -> None:
    presented = request.headers.get(REQUEST_ID_HEADER, "")
    g.request_id = presented if _VALID_REQUEST_ID.fullmatch(presented) else uuid.uuid4().hex
    g.request_started = time.perf_counter()


_METRIC_INSTRUMENTS = None
_METRICS_UNAVAILABLE = False

_SCAN_ENDPOINTS = {
    "discover": "url",
    "analyze_mendix_model": "mendix",
    "analyze_outsystems": "outsystems",
    "scan_application_target": "hybrid",
    "scan_all_application_targets": "hybrid",
    "run_scheduled_url_targets": "url_scheduled",
    "ingest_repository_scan": "repository",
    "notify_scan_failure": "repository",
    "trigger_repository_scan": "repository_dispatch",
}


def _metric_instruments():
    """Return optional OpenTelemetry instruments; never require cloud credentials."""
    global _METRIC_INSTRUMENTS, _METRICS_UNAVAILABLE
    if _METRIC_INSTRUMENTS is not None:
        return _METRIC_INSTRUMENTS
    if _METRICS_UNAVAILABLE:
        return None
    try:
        from opentelemetry import metrics
    except ImportError:
        _METRICS_UNAVAILABLE = True
        return None
    meter = metrics.get_meter("secguard.observability")
    _METRIC_INSTRUMENTS = {
        "requests": meter.create_counter("secguard.http.requests", unit="{request}"),
        "request_duration": meter.create_histogram("secguard.http.request.duration", unit="ms"),
        "scans": meter.create_counter("secguard.scans", unit="{scan}"),
        "scan_duration": meter.create_histogram("secguard.scans.duration", unit="ms"),
        "background_jobs": meter.create_counter("secguard.background.jobs", unit="{job}"),
        "background_job_duration": meter.create_histogram("secguard.background.jobs.duration", unit="ms"),
    }
    return _METRIC_INSTRUMENTS



def _background_job_log_fields(job_type: str, event: str, job_id: str, origin_request_id: str) -> dict:
    fields = {"job_type": job_type, "job_status": event}
    for name, value in (("job_id", job_id), ("origin_request_id", origin_request_id)):
        if isinstance(value, str) and _VALID_REQUEST_ID.fullmatch(value):
            fields[name] = value
    return fields


def _record_background_job_metrics(job_type: str, event: str, duration_ms: int | None) -> None:
    instruments = _metric_instruments()
    if not instruments or "background_jobs" not in instruments:
        return
    attributes = {"job.type": job_type, "job.event": event}
    instruments["background_jobs"].add(1, attributes)
    _record_background_job_duration(instruments, job_type, event, duration_ms)


def _record_background_job_duration(instruments, job_type: str, event: str, duration_ms: int | None) -> None:
    valid_outcome = event in {"completed", "partial", "failed", "cancelled"}
    valid_duration = type(duration_ms) is int and 0 <= duration_ms <= 86_400_000
    if valid_outcome and valid_duration and "background_job_duration" in instruments:
        instruments["background_job_duration"].record(
            duration_ms, {"job.type": job_type, "job.outcome": event}
        )


def record_background_job_event(
    job_type: str,
    event: str,
    duration_ms: int | None = None,
    *,
    job_id: str = "",
    origin_request_id: str = "",
) -> None:
    """Record bounded background-job metrics and correlated structured lifecycle logs."""
    if job_type not in {"ticket_sync", "report_export", "scan_worker", "url_discovery"}:
        return
    if event not in {"queued", "started", "completed", "partial", "failed", "retried", "cancelled"}:
        return
    logging.getLogger("secguard.jobs").info(
        "Background job lifecycle event",
        extra=_background_job_log_fields(job_type, event, job_id, origin_request_id),
    )
    _record_background_job_metrics(job_type, event, duration_ms)


def _route_label() -> str:
    rule = request.url_rule
    if rule is None or rule.rule == "/<path:path>":
        return "unmatched"
    return rule.rule


def _scan_outcome(endpoint: str, status: int, reported_outcome: str = "") -> str:
    if endpoint == "notify_scan_failure":
        return "failure"
    if endpoint == "trigger_repository_scan" and status < 400:
        return "accepted"
    if status >= 400:
        return "failure"
    outcome = str(reported_outcome or "").lower()
    if outcome in {"completed", "partial", "failed", "unsupported", "cancelled", "accepted", "skipped"}:
        return outcome
    return "success"


def _record_scan_metrics(
    instruments,
    duration_ms: float,
    status: int,
    endpoint: str,
    reported_outcome: str = "",
    reported_duration_ms: int | None = None,
) -> None:
    scan_type = _SCAN_ENDPOINTS.get(endpoint)
    if not scan_type:
        return
    outcome = _scan_outcome(endpoint, status, reported_outcome)
    attributes = {"scan.type": scan_type, "scan.outcome": outcome}
    instruments["scans"].add(1, attributes)
    timed_endpoints = {
        "discover", "analyze_mendix_model", "analyze_outsystems",
        "scan_application_target", "scan_all_application_targets", "run_scheduled_url_targets",
    }
    if endpoint in timed_endpoints:
        instruments["scan_duration"].record(duration_ms, attributes)
    elif endpoint == "ingest_repository_scan":
        if (
            type(reported_duration_ms) is int
            and 0 <= reported_duration_ms <= 3_600_000
        ):
            instruments["scan_duration"].record(reported_duration_ms, attributes)


def _record_metrics(
    duration_ms: float,
    status: int,
    reported_outcome: str = "",
    reported_duration_ms: int | None = None,
) -> None:
    instruments = _metric_instruments()
    if not instruments:
        return
    route = _route_label()
    method = request.method
    status_class = str(status // 100) + "xx"
    attributes = {"http.route": route, "http.request.method": method}
    instruments["requests"].add(1, {**attributes, "http.response.status_class": status_class})
    instruments["request_duration"].record(duration_ms, attributes)
    _record_scan_metrics(
        instruments, duration_ms, status, request.endpoint or "",
        reported_outcome, reported_duration_ms,
    )


def _finish_request(response):
    response.headers[REQUEST_ID_HEADER] = current_request_id()
    duration_ms = round((time.perf_counter() - g.get("request_started", time.perf_counter())) * 1000, 1)
    route = _route_label()
    quiet = request.path in _QUIET_PATHS and response.status_code < 400
    level = logging.DEBUG if quiet else logging.INFO
    # Use Flask's route template, never the raw URL path: repository owner/name
    # and application identifiers can be private customer metadata.
    scan_outcome = response.headers.get("X-SecGuard-Scan-Outcome", "")
    scan_duration = response.headers.get("X-SecGuard-Scan-Duration-Ms", "")
    scan_id = response.headers.get("X-SecGuard-Scan-ID", "")
    try:
        reported_duration_ms = int(scan_duration) if scan_duration else None
    except ValueError:
        reported_duration_ms = None
    extra = {
        "method": request.method, "path": route, "status": response.status_code,
        "duration_ms": duration_ms,
    }
    if scan_id and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", scan_id):
        extra["scan_id"] = scan_id
    LOG.log(
        level,
        "%s %s %s",
        request.method,
        route,
        response.status_code,
        extra=extra,
    )
    try:
        _record_metrics(
            duration_ms, response.status_code, scan_outcome, reported_duration_ms
        )
    except Exception as error:  # telemetry must never break a user request
        logging.getLogger(__name__).warning("Could not record observability metrics (%s)", type(error).__name__)
    return response


def install(app) -> None:
    """Give every request an ID, return it in X-Request-ID and log one access line."""
    app.before_request(_start_request)
    app.after_request(_finish_request)
