"""Notification preferences, idempotent queue, retry and event tests."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.notifications import channels, service
from backend.notifications.channels import Message
from backend.storage import db, notification_deliveries


def _preferences():
    return {
        **service.DEFAULT_PREFERENCES,
        "events": dict(service.DEFAULT_PREFERENCES["events"]),
        "channels": dict(service.DEFAULT_PREFERENCES["channels"]),
    }


def _use_file_queue(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "use_database", lambda: False)
    monkeypatch.setattr(notification_deliveries, "_path", lambda: tmp_path / "queue.json")


def _sample_enqueue_request(identifier="event-one"):
    return notification_deliveries.EnqueueRequest(
        event_type="new_findings",
        channel="slack",
        idempotency_key=identifier,
        dedupe_scope="same-finding",
        message={"title": "New finding", "lines": ["A high finding"], "link": ""},
        dedupe_window_minutes=60,
    )


def test_notification_preferences_validate_and_persist(monkeypatch):
    saved = {}
    monkeypatch.setattr(service.portfolio_settings, "load", lambda key: {})
    monkeypatch.setattr(service.portfolio_settings, "save", lambda key, value: saved.update(value))
    payload = {
        "events": {"scan_failure": False},
        "channels": {"slack": False},
        "digest_frequency": "daily",
        "dedupe_window_minutes": 90,
        "overdue_after_days": 45,
        "retry_max_attempts": 7,
        "retry_base_delay_seconds": 30,
    }
    result, problem = service.update_preferences(payload)
    assert not problem
    assert result["events"]["scan_failure"] is False
    assert result["channels"]["slack"] is False
    assert result["digest_frequency"] == "daily"
    assert saved["overdue_after_days"] == 45
    assert saved["retry_max_attempts"] == 7
    assert saved["retry_base_delay_seconds"] == 30


def test_notification_preferences_reject_invalid_frequency_and_dedupe(monkeypatch):
    monkeypatch.setattr(service.portfolio_settings, "load", lambda key: {})
    _, problem = service.update_preferences({"digest_frequency": "hourly"})
    assert "off, daily or weekly" in problem
    _, problem = service.update_preferences({"dedupe_window_minutes": 2})
    assert "between 5 and 1440" in problem


def test_notification_preferences_reject_invalid_retry_policy(monkeypatch):
    monkeypatch.setattr(service.portfolio_settings, "load", lambda key: {})
    _, problem = service.update_preferences({"retry_max_attempts": 11})
    assert "between 1 and 10" in problem
    _, problem = service.update_preferences({"retry_base_delay_seconds": 5})
    assert "between 15 and 600" in problem



def test_delivery_queue_deduplicates_within_configured_window(tmp_path, monkeypatch):
    _use_file_queue(tmp_path, monkeypatch)
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    request = _sample_enqueue_request()
    assert notification_deliveries.enqueue(request, now=now)
    duplicate = _sample_enqueue_request("event-two")
    assert not notification_deliveries.enqueue(duplicate, now=now + timedelta(minutes=10))
    assert notification_deliveries.enqueue(duplicate, now=now + timedelta(minutes=61))


def _retry_delivery_to_dead_letter(identifier, now):
    result = None
    for attempt in range(1, 6):
        result = notification_deliveries.finish(
            identifier,
            notification_deliveries.DeliveryOutcome(error_type="ConnectionError"),
            notification_deliveries.RetryPolicy(max_attempts=5),
            now=now,
        )
        if attempt < 5:
            assert result["status"] == "retry"
            notification_deliveries.claim_due(
                limit=1,
                now=now + timedelta(seconds=60 * (2 ** (attempt - 1))),
            )
    return result


def test_delivery_queue_retries_with_bounded_backoff(tmp_path, monkeypatch):
    _use_file_queue(tmp_path, monkeypatch)
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    request = _sample_enqueue_request()
    notification_deliveries.enqueue(request, now=now)
    claimed = notification_deliveries.claim_due(limit=1, now=now)
    assert len(claimed) == 1 and claimed[0]["status"] == "sending"
    result = _retry_delivery_to_dead_letter(claimed[0]["id"], now)
    assert result["attempts"] == 5 and result["status"] == "dead"
    history = notification_deliveries.recent(limit=10)
    assert any(item["status"] == "dead" and item["last_error"] == "ConnectionError" for item in history)


def test_delivery_retry_delay_uses_configured_base(tmp_path, monkeypatch):
    _use_file_queue(tmp_path, monkeypatch)
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    assert notification_deliveries.enqueue(_sample_enqueue_request(), now=now)
    claimed = notification_deliveries.claim_due(limit=1, now=now)
    result = notification_deliveries.finish(
        claimed[0]["id"],
        notification_deliveries.DeliveryOutcome(error_type="ConnectionError"),
        notification_deliveries.RetryPolicy(max_attempts=7, base_delay_seconds=30),
        now=now,
    )
    assert result["status"] == "retry"
    assert datetime.fromisoformat(result["next_attempt_at"]) == now + timedelta(seconds=30)


def test_enqueue_event_respects_event_and_channel_subscriptions(monkeypatch):
    prefs = _preferences()
    prefs["events"]["new_findings"] = True
    prefs["channels"]["slack"] = True
    monkeypatch.setattr(service, "preferences", lambda: prefs)
    monkeypatch.setattr(channels, "configured", lambda: {"slack": True, "teams": False, "email": False})
    queued = []
    monkeypatch.setattr(
        service.notification_deliveries,
        "enqueue",
        lambda request, **kwargs: queued.append(request) or True,
    )
    now = datetime(2026, 12, 10, tzinfo=timezone.utc)
    assert service.enqueue_event("new_findings", Message("Finding", ["high"]), dedupe_key="finding-a", now=now) == 1
    assert queued[0].channel == "slack"
    prefs["events"]["new_findings"] = False
    assert service.enqueue_event("new_findings", Message("Finding", ["high"]), dedupe_key="finding-b", now=now) == 0


def test_worker_retries_failed_channel_and_reports_dead_letter(monkeypatch):
    row = {
        "id": "delivery-1",
        "channel": "slack",
        "message": {"title": "Title", "lines": ["line"], "link": ""},
    }
    monkeypatch.setattr(service.notification_deliveries, "claim_due", lambda **kwargs: [row])
    finished = []
    monkeypatch.setattr(
        service.notification_deliveries,
        "finish",
        lambda identifier, outcome, policy, **kwargs: finished.append((identifier, outcome, policy, kwargs)) or {"status": "retry"},
    )
    monkeypatch.setattr(channels, "send_channel", lambda channel, message: "failed (ConnectionError)")
    result = service.drain_pending()
    assert result == {"sent": 0, "retry": 1, "dead": 0, "suppressed": 0, "deferred": 0}
    assert finished[0][1].error_type == "ConnectionError"
    assert finished[0][2].max_attempts == 5


def test_objective_regression_is_queued_and_overdue_timer_is_started(monkeypatch):
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    state = {}
    monkeypatch.setattr(service.objective_store, "load", lambda: {"max_critical": 0})
    monkeypatch.setattr(
        service.portfolio_settings,
        "load",
        lambda key: state.get(key, {}),
    )
    monkeypatch.setattr(
        service.portfolio_settings,
        "save",
        lambda key, value: state.__setitem__(key, value),
    )
    monkeypatch.setattr(service, "preferences", _preferences)
    monkeypatch.setattr(channels, "configured", lambda: {"slack": True, "teams": False, "email": False})
    queued = []
    monkeypatch.setattr(
        service.notification_deliveries,
        "enqueue",
        lambda request, **kwargs: queued.append(request) or True,
    )
    previous = {
        "id": "app-1",
        "name": "api",
        "security": {"severity_counts": {"critical": 0}},
        "repository": {"health": {"overall": {"score": 99}}, "maintainability": {"rating": 4.5}},
    }
    current = {
        **previous,
        "updated_at": now.isoformat(),
        "security": {"severity_counts": {"critical": 1}},
    }
    assert service.observe_application_scan(current, previous, now=now) == 1
    assert queued[0].event_type == "objective_regression"
    assert state[service.OBJECTIVE_STATE_KEY]["app-1"]["max_critical"]["first_missed_at"] == now.isoformat()


def test_overdue_objective_worker_queues_once(monkeypatch):
    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    state = {
        "app-1": {
            "max_critical": {
                "first_missed_at": (now - timedelta(days=31)).isoformat(),
            }
        }
    }
    prefs = _preferences()
    prefs["overdue_after_days"] = 30
    monkeypatch.setattr(service, "preferences", lambda: prefs)
    monkeypatch.setattr(service.objective_store, "load", lambda: {"max_critical": 0})
    monkeypatch.setattr(service.portfolio_settings, "load", lambda key: state if key == service.OBJECTIVE_STATE_KEY else {})
    monkeypatch.setattr(service.portfolio_settings, "save", lambda key, value: state.update(value) if key == service.OBJECTIVE_STATE_KEY else None)
    monkeypatch.setattr(
        service,
        "latest_repository_scans",
        lambda: {"acme/api": {
            "id": "app-1", "name": "api", "severity_counts": {"critical": 1},
            "maintainability": 4.0, "health": {"overall": {"score": 70}},
        }},
    )
    monkeypatch.setattr(channels, "configured", lambda: {"slack": True, "teams": False, "email": False})
    queued = []
    monkeypatch.setattr(
        service.notification_deliveries,
        "enqueue",
        lambda request, **kwargs: queued.append(request) or True,
    )
    assert service._queue_overdue_objectives(now) == 1
    assert queued[0].event_type == "overdue_objective"
    assert state["app-1"]["max_critical"]["overdue_notified"] is True



def test_daily_digest_uses_one_day_and_is_not_labelled_weekly(monkeypatch):
    prefs = _preferences()
    prefs["digest_frequency"] = "daily"
    prefs["last_digest_period"] = ""
    monkeypatch.setattr(service, "preferences", lambda: prefs)
    observed = {}
    monkeypatch.setattr(service, "digest_rows", lambda now, days: observed.update({"days": days}) or [])
    monkeypatch.setattr(service, "enqueue_event", lambda event_type, message, **kwargs: observed.update({
        "event_type": event_type, "title": message.title, "lines": message.lines
    }) or 1)
    monkeypatch.setattr(service.portfolio_settings, "save", lambda key, value: None)

    now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    assert service._queue_due_digest(now) == 1
    assert observed["days"] == 1
    assert observed["title"] == "SecGuard daily digest"
    assert "new this day" in observed["lines"][1]


def _action_failure_callback():
    root = Path(__file__).resolve().parents[1]
    action = (root / "action.yml").read_text(encoding="utf-8")
    start = action.index("- name: Notify SecGuard of scan failure")
    end = action.index("- name: Clean up temporary Mendix export tools", start)
    return action[start:end]


def test_action_failure_callback_is_scoped_to_trusted_default_branch():
    callback = _action_failure_callback()
    assert "github.event_name == 'schedule'" in callback
    assert "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)" in callback
    assert "github.event_name != 'pull_request'" in callback
    assert "steps.scan.outputs.scan_status != 'completed'" in callback
    assert "/api/notifications/scan-failure" in callback


def test_action_failure_callback_uses_runner_oidc_without_secrets_or_redirects():
    callback = _action_failure_callback()
    assert "ACTIONS_ID_TOKEN_REQUEST_URL" in callback
    assert "env.ACTIONS_ID_TOKEN_REQUEST_URL" not in callback
    assert 'os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN"' in callback
    assert "HTTPRedirectHandler" in callback
    assert 'server_parts.scheme != "https"' in callback
    assert "SECGUARD_API_TOKEN" not in callback
    assert "GITHUB_RUN_ID" not in callback

def test_notification_worker_template_is_minimal_and_scheduled():
    root = Path(__file__).resolve().parents[1]
    workflow = (root / "integrations" / "github" / "secguard-notifications-worker.yml").read_text(encoding="utf-8")

    assert 'cron: "*/5 * * * *"' in workflow
    assert "workflow_dispatch:" in workflow
    assert "permissions: {}" in workflow
    assert "/api/notifications/worker" in workflow
    assert "SECGUARD_API_TOKEN" in workflow

def test_worker_enforces_per_channel_batch_rate_limit(monkeypatch):
    rows = [
        {"id": f"delivery-{index}", "channel": "slack", "message": {"title": "Title", "lines": []}}
        for index in range(12)
    ]
    deferred = []
    sent = []
    monkeypatch.setattr(service.notification_deliveries, "claim_due", lambda **kwargs: rows)
    monkeypatch.setattr(service.notification_deliveries, "defer", lambda identifier, **kwargs: deferred.append(identifier))
    monkeypatch.setattr(
        service.notification_deliveries,
        "finish",
        lambda identifier, outcome, policy, **kwargs: {"status": "sent"},
    )
    monkeypatch.setattr(channels, "send_channel", lambda channel, message: sent.append(channel) or "sent")

    result = service.drain_pending(limit=100)
    assert result["sent"] == 10
    assert result["deferred"] == 2
    assert len(sent) == 10
    assert deferred == ["delivery-10", "delivery-11"]




def test_retention_failure_is_a_supported_notification_event():
    preferences = service.preferences()
    assert preferences["events"]["retention_failure"] is True
    updated, error = service.update_preferences({"events": {"retention_failure": False}})
    assert error == ""
    assert updated["events"]["retention_failure"] is False
    assert service.event_enabled("retention_failure") is False


def test_retention_failure_alert_queues_only_aggregate_safe_details(monkeypatch):
    captured = {}

    def enqueue(event_type, message, **kwargs):
        captured.update({"event_type": event_type, "message": message, **kwargs})
        return 1

    monkeypatch.setattr(alerts.service, "enqueue_event", enqueue)
    result = alerts.notify_retention_failure({
        "status": "partial",
        "failed": [{"application_id": "private-app-id", "error": "OSError"}],
        "session_cleanup_error": "PermissionError",
    })

    assert result is True
    assert captured["event_type"] == "retention_failure"
    assert "Failed scan deletions: 1." in captured["message"].lines
    assert "Expired-session cleanup error: PermissionError." in captured["message"].lines
    assert "private-app-id" not in str(captured["message"])
    assert "private-app-id" not in captured["dedupe_key"]


def test_retention_failure_notification_is_queued_only_for_partial_runs(monkeypatch):
    queued = []
    monkeypatch.setattr(retention, "_queue_retention_alert", lambda result: queued.append(result))
    monkeypatch.setattr(retention.sessions, "prune_expired", lambda: 0)

    result = retention.prune(days=0, now=NOW)

    assert result["status"] == "disabled"
    assert queued == [result]
