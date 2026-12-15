"""Notification preferences, event subscriptions, deduplication and delivery worker."""

from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.config import settings
from backend.notifications import channels
from backend.notifications.channels import Message
from backend.portfolio.applications import latest_repository_scans
from backend.portfolio.objectives import evaluate
from backend.reports.digest import digest_message, digest_rows
from backend.storage import notification_deliveries, objectives as objective_store, portfolio_settings

PREFERENCES_KEY = "notification_preferences"
OBJECTIVE_STATE_KEY = "notification_objective_state"
EVENT_TYPES = {
    "new_findings": "New critical/high findings",
    "scan_failure": "Repository scan failures",
    "retention_failure": "Retention cleanup failures",
    "objective_regression": "Objective regressions",
    "overdue_objective": "Overdue objectives",
    "weekly_digest": "Portfolio digest",
}
CHANNELS = ("slack", "teams", "email")
DEFAULT_PREFERENCES = {
    "events": {event: True for event in EVENT_TYPES},
    "channels": {channel: True for channel in CHANNELS},
    "digest_frequency": "weekly",
    "dedupe_window_minutes": 60,
    "overdue_after_days": 30,
    "retry_max_attempts": 5,
    "retry_base_delay_seconds": 60,
    "last_digest_period": "",
}
MAX_ATTEMPTS = 5
MAX_PER_CHANNEL_PER_RUN = 10
log = logging.getLogger(__name__)


def _stored_mapping(stored: dict[str, Any], key: str) -> dict[str, Any]:
    value = stored.get(key)
    return value if isinstance(value, dict) else {}


def _bounded_setting(value: object, minimum: int, maximum: int, default: int) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and minimum <= value <= maximum:
        return value
    return default


def _digest_frequency(value: object) -> str:
    return value if isinstance(value, str) and value in {"off", "daily", "weekly"} else "weekly"


def preferences() -> dict[str, Any]:
    stored = portfolio_settings.load(PREFERENCES_KEY)
    return {
        **DEFAULT_PREFERENCES,
        "events": {**DEFAULT_PREFERENCES["events"], **_stored_mapping(stored, "events")},
        "channels": {**DEFAULT_PREFERENCES["channels"], **_stored_mapping(stored, "channels")},
        "digest_frequency": _digest_frequency(stored.get("digest_frequency")),
        "dedupe_window_minutes": _bounded_setting(
            stored.get("dedupe_window_minutes"),
            5,
            1440,
            DEFAULT_PREFERENCES["dedupe_window_minutes"],
        ),
        "overdue_after_days": _bounded_setting(
            stored.get("overdue_after_days"),
            1,
            365,
            DEFAULT_PREFERENCES["overdue_after_days"],
        ),
        "retry_max_attempts": _bounded_setting(
            stored.get("retry_max_attempts"),
            1,
            10,
            DEFAULT_PREFERENCES["retry_max_attempts"],
        ),
        "retry_base_delay_seconds": _bounded_setting(
            stored.get("retry_base_delay_seconds"),
            15,
            600,
            DEFAULT_PREFERENCES["retry_base_delay_seconds"],
        ),
        "last_digest_period": stored.get("last_digest_period")
        if isinstance(stored.get("last_digest_period"), str)
        else "",
    }


def _validate_subscription_map(value: object, allowed: set[str], label: str) -> str:
    if not isinstance(value, dict) or not set(value).issubset(allowed):
        return f"Unknown notification {label}."
    if any(not isinstance(selected, bool) for selected in value.values()):
        return f"Notification {label} values must be true or false."
    return ""


def _validate_retry_policy(payload: dict[str, Any], current: dict[str, Any]) -> tuple[int, int, str]:
    attempts = payload.get("retry_max_attempts", current["retry_max_attempts"])
    if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= 10:
        return 0, 0, "Retry attempts must be between 1 and 10."
    delay = payload.get("retry_base_delay_seconds", current["retry_base_delay_seconds"])
    if isinstance(delay, bool) or not isinstance(delay, int) or not 15 <= delay <= 600:
        return 0, 0, "Retry base delay must be between 15 and 600 seconds."
    return attempts, delay, ""


def _validate_scalar_preferences(payload: dict[str, Any], current: dict[str, Any]) -> tuple[str, int, int, int, int, str]:
    frequency = payload.get("digest_frequency", current["digest_frequency"])
    if frequency not in ("off", "daily", "weekly"):
        return "", 0, 0, 0, 0, "Digest frequency must be off, daily or weekly."
    dedupe = payload.get("dedupe_window_minutes", current["dedupe_window_minutes"])
    if isinstance(dedupe, bool) or not isinstance(dedupe, int) or not 5 <= dedupe <= 1440:
        return "", 0, 0, 0, 0, "Deduplication window must be between 5 and 1440 minutes."
    overdue = payload.get("overdue_after_days", current["overdue_after_days"])
    if isinstance(overdue, bool) or not isinstance(overdue, int) or not 1 <= overdue <= 365:
        return "", 0, 0, 0, 0, "Overdue threshold must be between 1 and 365 days."
    attempts, delay, problem = _validate_retry_policy(payload, current)
    if problem:
        return "", 0, 0, 0, 0, problem
    return frequency, dedupe, overdue, attempts, delay, ""


def update_preferences(payload: object) -> tuple[dict[str, Any], str]:
    if not isinstance(payload, dict):
        return preferences(), "Notification preferences must be a JSON object."
    current = preferences()
    events = payload.get("events", {})
    selected_channels = payload.get("channels", {})
    problem = _validate_subscription_map(events, set(EVENT_TYPES), "event type")
    if problem:
        return current, problem
    problem = _validate_subscription_map(selected_channels, set(CHANNELS), "channel")
    if problem:
        return current, problem
    frequency, dedupe, overdue, attempts, delay, problem = _validate_scalar_preferences(payload, current)
    if problem:
        return current, problem
    current["events"].update(events)
    current["channels"].update(selected_channels)
    current["digest_frequency"] = frequency
    current["dedupe_window_minutes"] = dedupe
    current["overdue_after_days"] = overdue
    current["retry_max_attempts"] = attempts
    current["retry_base_delay_seconds"] = delay
    portfolio_settings.save(PREFERENCES_KEY, current)
    return current, ""


def event_enabled(event_type: str) -> bool:
    return bool(preferences()["events"].get(event_type, False))


def _message_data(message: Message) -> dict[str, Any]:
    return {"title": message.title, "lines": list(message.lines), "link": message.link}


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def enqueue_event(
    event_type: str,
    message: Message,
    *,
    dedupe_key: str,
    event_id: str | None = None,
    now: datetime | None = None,
    force: bool = False,
) -> int:
    prefs = preferences()
    if event_type not in EVENT_TYPES or (not force and not prefs["events"].get(event_type)):
        return 0
    configured = channels.configured()
    queued = 0
    unique_event = event_id or uuid.uuid4().hex
    for channel in CHANNELS:
        if not prefs["channels"].get(channel) or not configured.get(channel):
            continue
        request = notification_deliveries.EnqueueRequest(
            event_type=event_type,
            channel=channel,
            idempotency_key=_digest(f"{event_type}:{unique_event}:{channel}"),
            dedupe_scope=_digest(f"{event_type}:{dedupe_key}:{channel}"),
            message=_message_data(message),
            dedupe_window_minutes=prefs["dedupe_window_minutes"],
        )
        inserted = notification_deliveries.enqueue(request, now=now)
        queued += int(inserted)
    return queued


def _message_from_row(row: dict[str, Any]) -> Message:
    data = row.get("message") or {}
    return Message(
        title=str(data.get("title") or "SecGuard notification"),
        lines=[str(line) for line in data.get("lines") or []],
        link=str(data.get("link") or ""),
    )


def drain_pending(limit: int = 100, now: datetime | None = None) -> dict[str, int]:
    counts = {"sent": 0, "retry": 0, "dead": 0, "suppressed": 0, "deferred": 0}
    prefs = preferences()
    retry_policy = notification_deliveries.RetryPolicy(
        max_attempts=prefs["retry_max_attempts"],
        base_delay_seconds=prefs["retry_base_delay_seconds"],
    )
    channel_counts: dict[str, int] = {}
    for row in notification_deliveries.claim_due(limit=limit, now=now):
        channel = str(row.get("channel") or "")
        if channel_counts.get(channel, 0) >= MAX_PER_CHANNEL_PER_RUN:
            notification_deliveries.defer(str(row["id"]), seconds=60, now=now)
            counts["deferred"] += 1
            continue
        channel_counts[channel] = channel_counts.get(channel, 0) + 1
        result = channels.send_channel(channel, _message_from_row(row))
        if result == "sent":
            status = notification_deliveries.finish(
                str(row["id"]), notification_deliveries.DeliveryOutcome(success=True),
                retry_policy, now=now,
            )
            counts["sent"] += 1
        elif result.startswith("suppressed"):
            notification_deliveries.finish(
                str(row["id"]), notification_deliveries.DeliveryOutcome(suppressed=True),
                retry_policy, now=now,
            )
            counts["suppressed"] += 1
        else:
            error_type = result.removeprefix("failed (").removesuffix(")")
            status = notification_deliveries.finish(
                str(row["id"]),
                notification_deliveries.DeliveryOutcome(error_type=error_type),
                retry_policy,
                now=now,
            )
            if status and status["status"] == "dead":
                counts["dead"] += 1
            else:
                counts["retry"] += 1
    return counts


def _period(now: datetime, frequency: str) -> str:
    if frequency == "daily":
        return now.date().isoformat()
    week = now.isocalendar()
    return f"{week.year}-W{week.week:02d}"


def _queue_due_digest(now: datetime) -> int:
    prefs = preferences()
    frequency = prefs["digest_frequency"]
    if frequency == "off" or not prefs["events"].get("weekly_digest"):
        return 0
    period = _period(now, frequency)
    if prefs.get("last_digest_period") == period:
        return 0
    queued = enqueue_event(
        "weekly_digest",
        digest_message(digest_rows(now, days=1 if frequency == "daily" else 7), "day" if frequency == "daily" else "week"),
        dedupe_key=f"portfolio:{period}",
        event_id=period,
        now=now,
    )
    if queued:
        prefs["last_digest_period"] = period
        portfolio_settings.save(PREFERENCES_KEY, prefs)
    return queued


def _application_objectives(application: dict[str, Any]) -> dict[str, Any]:
    repository = application.get("repository") or {}
    security = application.get("security") or {}
    maintainability = repository.get("maintainability") or {}
    return {
        "severity_counts": security.get("severity_counts") or {},
        "maintainability": maintainability.get("rating") if isinstance(maintainability, dict) else maintainability,
        "health": repository.get("health") or {},
    }


def _observe_objective_result(
    result: dict[str, Any],
    previous_by_id: dict[str, bool | None],
    app_state: dict[str, Any],
    application: dict[str, Any],
    current_time: datetime,
) -> int:
    objective_id = result["id"]
    if result["met"] is True or result["met"] is None:
        app_state.pop(objective_id, None)
        return 0
    entry = dict(app_state.get(objective_id) or {})
    entry.setdefault("first_missed_at", current_time.isoformat())
    app_state[objective_id] = entry
    if previous_by_id.get(objective_id) is not True:
        return 0
    application_id = str(application.get("id") or "")
    name = str(application.get("name") or application_id)
    message = Message(
        title=f"SecGuard: objective regression in {name}",
        lines=[
            f"{result['label']}: target {result['target']}; current value {result['actual']}.",
            "A previously met portfolio objective is now missed.",
        ],
        link=f"{settings.PUBLIC_URL}/application-health.html?application={application_id}"
        if settings.PUBLIC_URL else "",
    )
    return enqueue_event(
        "objective_regression",
        message,
        dedupe_key=f"{application_id}:{objective_id}",
        event_id=f"{application_id}:{objective_id}:{application.get('updated_at', '')}",
        now=current_time,
    )


def observe_application_scan(
    application: dict[str, Any],
    previous: dict[str, Any] | None,
    *,
    now: datetime | None = None,
) -> int:
    """Track objective state, queue regressions and start overdue timers."""
    application_id = str(application.get("id") or "")
    objectives = objective_store.load()
    if not application_id or not objectives:
        return 0
    current_time = now or datetime.now(timezone.utc)
    current_results = evaluate(objectives, _application_objectives(application))["results"]
    previous_results = evaluate(objectives, _application_objectives(previous))["results"] if previous else []
    previous_by_id = {item["id"]: item["met"] for item in previous_results}
    state = portfolio_settings.load(OBJECTIVE_STATE_KEY)
    app_state = dict(state.get(application_id) or {})
    queued = sum(
        _observe_objective_result(result, previous_by_id, app_state, application, current_time)
        for result in current_results
    )
    state[application_id] = app_state
    portfolio_settings.save(OBJECTIVE_STATE_KEY, state)
    return queued


def _missed_objective_time(first: object, application_id: str) -> datetime | None:
    try:
        return datetime.fromisoformat(str(first).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        log.warning("Ignoring invalid overdue-objective timestamp for %s.", application_id)
        return None


def _overdue_objective_message(
    application: dict[str, Any],
    result: dict[str, Any],
    days: int,
) -> Message:
    application_id = str(application.get("id") or "")
    name = str(application.get("name") or application_id)
    return Message(
        title=f"SecGuard: overdue objective in {name}",
        lines=[
            f"{result['label']} has remained unmet for at least {days} days.",
            f"Target: {result['target']}; latest value: {result['actual']}.",
        ],
        link=f"{settings.PUBLIC_URL}/application-health.html?application={application_id}"
        if settings.PUBLIC_URL else "",
    )


def _queue_overdue_result(
    application: dict[str, Any],
    result: dict[str, Any],
    entry: dict[str, Any],
    threshold: timedelta,
    preferences_data: dict[str, Any],
    now: datetime,
) -> tuple[dict[str, Any], int]:
    if result["met"] is True or result["met"] is None:
        return {}, 0
    first = entry.get("first_missed_at")
    if not first or entry.get("overdue_notified"):
        return entry, 0
    application_id = str(application.get("id") or "")
    missed_at = _missed_objective_time(first, application_id)
    if missed_at is None or now - missed_at < threshold:
        return entry, 0
    message = _overdue_objective_message(
        application, result, preferences_data["overdue_after_days"]
    )
    added = enqueue_event(
        "overdue_objective",
        message,
        dedupe_key=f"{application_id}:{result['id']}",
        event_id=f"{application_id}:{result['id']}:{first}",
        now=now,
    )
    if added:
        entry["overdue_notified"] = True
    return entry, added


def _queue_overdue_for_application(
    application: dict[str, Any],
    objectives: dict[str, Any],
    state: dict[str, Any],
    preferences_data: dict[str, Any],
    now: datetime,
) -> tuple[dict[str, Any], int]:
    application_id = str(application.get("id") or "")
    app_state = dict(state.get(application_id) or {})
    threshold = timedelta(days=preferences_data["overdue_after_days"])
    queued = 0
    for result in evaluate(objectives, application)["results"]:
        entry, added = _queue_overdue_result(
            application,
            result,
            dict(app_state.get(result["id"]) or {}),
            threshold,
            preferences_data,
            now,
        )
        if result["met"] is True or result["met"] is None:
            app_state.pop(result["id"], None)
        elif added:
            app_state[result["id"]] = entry
        queued += added
    return app_state, queued


def _queue_overdue_objectives(now: datetime) -> int:
    prefs = preferences()
    if not prefs["events"].get("overdue_objective"):
        return 0
    objectives = objective_store.load()
    if not objectives:
        return 0
    state = portfolio_settings.load(OBJECTIVE_STATE_KEY)
    queued = 0
    for application in latest_repository_scans().values():
        application_id = str(application.get("id") or "")
        if not application_id:
            continue
        app_state, added = _queue_overdue_for_application(
            application, objectives, state, prefs, now
        )
        state[application_id] = app_state
        queued += added
    portfolio_settings.save(OBJECTIVE_STATE_KEY, state)
    return queued


def process_worker(now: datetime | None = None, limit: int = 100) -> dict[str, Any]:
    current = now or datetime.now(timezone.utc)
    errors = 0
    try:
        digest_queued = _queue_due_digest(current)
    except Exception as error:
        log.warning("Notification digest scheduling failed: %s", type(error).__name__)
        digest_queued = 0
        errors += 1
    try:
        overdue_queued = _queue_overdue_objectives(current)
    except Exception as error:
        log.warning("Overdue-objective scheduling failed: %s", type(error).__name__)
        overdue_queued = 0
        errors += 1
    try:
        deliveries = drain_pending(limit=limit, now=current)
    except Exception as error:
        log.warning("Notification delivery worker failed: %s", type(error).__name__)
        deliveries = {"sent": 0, "retry": 0, "dead": 0, "suppressed": 0, "deferred": 0}
        errors += 1
    return {
        "digest_queued": digest_queued,
        "overdue_queued": overdue_queued,
        "deliveries": deliveries,
        "errors": errors,
    }


def send_test(channel: str | None = None) -> dict[str, str]:
    message = Message(
        title="SecGuard test notification",
        lines=["This confirms that the selected notification channel can receive messages."],
    )
    configured = channels.configured()
    selected = [channel] if channel else list(CHANNELS)
    return {
        name: channels.send_channel(name, message)
        for name in selected
        if name in CHANNELS and configured.get(name)
    }


def delivery_status(limit: int = 50) -> list[dict[str, Any]]:
    return notification_deliveries.recent(max(1, min(limit, 200)))
