from datetime import UTC, datetime

from backend.config import settings
from backend.notifications import alerts
from backend.storage import audit, retention, scans

NOW = datetime(2026, 10, 26, tzinfo=UTC)


def _scan(application_id, updated_at, repository="acme/api"):
    scans.save_application({"id": application_id, "name": application_id, "final_url": "", "requested_url": "",
                            "platform": "Repository", "created_at": updated_at, "updated_at": updated_at,
                            "repository": {"repository": {"name": repository}}})


def test_old_scans_go_but_each_system_keeps_its_newest():
    applications = [
        {"id": "old", "repository": "acme/api", "updated_at": "2026-01-01T00:00:00+00:00"},
        {"id": "recent", "repository": "acme/api", "updated_at": "2026-10-20T00:00:00+00:00"},
        {"id": "newest", "repository": "acme/api", "updated_at": "2026-10-25T00:00:00+00:00"},
        {"id": "only", "repository": "acme/web", "updated_at": "2025-01-01T00:00:00+00:00"},
        {"id": "undated", "repository": "acme/api"},
    ]

    assert retention.expired(applications, "2026-10-01T00:00:00+00:00") == ["old"]


def test_web_scans_are_grouped_by_url():
    applications = [
        {"id": "a", "url": "https://Example.test/", "updated_at": "2026-01-01T00:00:00+00:00"},
        {"id": "b", "url": "https://example.test/", "updated_at": "2026-02-01T00:00:00+00:00"},
    ]

    assert retention.expired(applications, "2026-10-01T00:00:00+00:00") == ["a"]


def test_prune_deletes_expired_scans(client):
    _scan("old", "2026-01-01T00:00:00+00:00")
    _scan("new", "2026-10-25T00:00:00+00:00")

    result = retention.prune(days=30, now=NOW)

    assert result["deleted"] == ["old"]
    assert not scans.application_exists("old") and scans.application_exists("new")



def test_prune_respects_active_legal_holds_and_audits_the_run(client):
    from backend.storage import privacy

    _scan("held-old", "2026-01-01T00:00:00+00:00")
    _scan("new", "2026-10-25T00:00:00+00:00")
    privacy.create_hold("hold-1", "held-old", "Preserve for investigation", "data-owner")

    result = retention.prune(days=30, now=NOW)

    assert result["deleted"] == []
    assert result["held"] == ["held-old"]
    assert scans.application_exists("held-old")
    events, total = audit.search({"action": "retention.prune"}, limit=10)
    assert total >= 1
    assert events[0]["metadata"]["held_count"] == 1
    assert events[0]["metadata"]["deleted_count"] == 0


def test_dry_run_and_disabled_retention_delete_nothing(client, monkeypatch):
    _scan("old", "2026-01-01T00:00:00+00:00")
    _scan("new", "2026-10-25T00:00:00+00:00")
    monkeypatch.setattr(settings, "SCAN_RETENTION_DAYS", 0)

    assert retention.prune(now=NOW)["deleted"] == []
    assert retention.prune(days=30, dry_run=True, now=NOW)["deleted"] == ["old"]
    assert scans.application_exists("old")


def test_prune_endpoint_needs_credentials(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "t0ken")
    monkeypatch.setattr(settings, "SCAN_RETENTION_DAYS", 30)
    _scan("old", "2000-01-01T00:00:00+00:00")
    _scan("new", "2099-01-01T00:00:00+00:00")
    remote = {"REMOTE_ADDR": "203.0.113.9"}

    assert client.post("/api/retention/prune", environ_base=remote).status_code == 401

    response = client.post("/api/retention/prune?dry_run=1", headers={"Authorization": "Bearer t0ken"},
                           environ_base=remote)
    assert response.get_json()["deleted"] == ["old"] and scans.application_exists("old")


def test_cli_prints_the_result(client, capsys):
    _scan("old", "2000-01-01T00:00:00+00:00")
    _scan("new", "2099-01-01T00:00:00+00:00")

    assert retention.main(["--days", "30", "--dry-run"]) == 0
    assert '"old"' in capsys.readouterr().out


def test_retention_cutoff_is_strict_and_keeps_exact_boundary():
    applications = [
        {"id": "older", "repository": "acme/api", "updated_at": "2026-09-25T23:59:59+00:00"},
        {"id": "boundary", "repository": "acme/api", "updated_at": "2026-09-26T00:00:00+00:00"},
        {"id": "newest", "repository": "acme/api", "updated_at": "2026-10-01T00:00:00+00:00"},
    ]
    assert retention.expired(applications, "2026-09-26T00:00:00+00:00") == ["older"]


def _get_retention_policy(client, token="t0ken"):
    remote = {"REMOTE_ADDR": "203.0.113.9"}
    return client.get(
        "/api/retention/policy",
        headers={"X-API-Key": token},
        environ_base=remote,
    )


def test_retention_policy_endpoint_requires_admin_auth(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "t0ken")
    response = client.get("/api/retention/policy", environ_base={"REMOTE_ADDR": "203.0.113.9"})
    assert response.status_code == 401


def test_retention_policy_endpoint_reports_effective_validated_settings(client, monkeypatch):
    monkeypatch.delenv("SECGUARD_SCAN_RETENTION_DAYS", raising=False)
    monkeypatch.setattr(settings, "API_TOKEN", "t0ken")
    monkeypatch.setattr(settings, "SCAN_RETENTION_DAYS", 45)

    response = _get_retention_policy(client)
    payload = response.get_json()

    assert response.status_code == 200
    assert payload["scan_retention_days"] == 45
    assert payload["enabled"] is True
    assert payload["configuration_valid"] is True
    assert payload["newest_scan_per_system_preserved"] is True
    assert payload["findings_deleted_with_expired_scan"] is True
    assert payload["dry_run_supported"] is True
    assert payload["audit_action"] == "retention.prune"
    assert payload["expired_sessions_pruned_with_scheduled_run"] is True


def test_retention_policy_endpoint_disables_negative_configuration(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "t0ken")
    monkeypatch.setattr(settings, "SCAN_RETENTION_DAYS", -7)

    payload = _get_retention_policy(client).get_json()

    assert payload["scan_retention_days"] == 0
    assert payload["enabled"] is False
    assert payload["configuration_valid"] is False
    assert "integer greater than or equal to zero" in payload["configuration_error"]


def test_retention_policy_endpoint_disables_malformed_environment_configuration(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "t0ken")
    monkeypatch.setenv("SECGUARD_SCAN_RETENTION_DAYS", "not-a-number")

    payload = _get_retention_policy(client).get_json()

    assert payload["scan_retention_days"] == 0
    assert payload["enabled"] is False
    assert payload["configuration_valid"] is False
    assert "integer" in payload["configuration_error"]


def test_prune_continues_after_one_record_fails_and_reports_partial_result(client, monkeypatch):
    _scan("first-fails", "2026-01-01T00:00:00+00:00", repository="acme/one")
    _scan("second-succeeds", "2026-01-02T00:00:00+00:00", repository="acme/two")
    _scan("newest-one", "2026-10-25T00:00:00+00:00", repository="acme/one")
    _scan("newest-two", "2026-10-25T00:00:00+00:00", repository="acme/two")
    original = scans.delete_application

    def fail_one(application_id):
        if application_id == "first-fails":
            raise OSError("temporary storage failure")
        return original(application_id)

    monkeypatch.setattr(scans, "delete_application", fail_one)
    result = retention.prune(days=30, now=NOW)

    assert result["status"] == "partial"
    assert result["candidate_count"] == 2
    assert result["deleted"] == ["second-succeeds"]
    assert result["failed"] == [{"application_id": "first-fails", "error": "OSError"}]
    assert scans.application_exists("first-fails")
    assert not scans.application_exists("second-succeeds")
    events, _ = audit.search({"action": "retention.prune"}, limit=10)
    assert events[0]["outcome"] == "partial"
    assert events[0]["metadata"]["failed_count"] == 1


def test_prune_endpoint_returns_multi_status_for_partial_cleanup(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "t0ken")
    monkeypatch.setattr(settings, "SCAN_RETENTION_DAYS", 30)
    _scan("partial-api-fails", "2000-01-01T00:00:00+00:00", repository="acme/partial")
    _scan("partial-api-newest", "2099-01-01T00:00:00+00:00", repository="acme/partial")
    monkeypatch.setattr(scans, "delete_application", lambda application_id: (_ for _ in ()).throw(OSError()))

    response = client.post("/api/retention/prune", headers={"Authorization": "Bearer t0ken"},
                           environ_base={"REMOTE_ADDR": "203.0.113.9"})

    assert response.status_code == 207
    assert response.get_json()["success"] is False
    assert response.get_json()["status"] == "partial"
    assert response.get_json()["failed"][0]["application_id"] == "partial-api-fails"



def test_retention_runs_endpoint_returns_persisted_audit_history(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "t0ken")
    retention.prune(days=0, now=NOW)

    response = client.get(
        "/api/retention/runs?limit=10",
        headers={"Authorization": "Bearer t0ken"},
        environ_base={"REMOTE_ADDR": "203.0.113.9"},
    )

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["total"] >= 1
    assert payload["runs"][0]["action"] == "retention.prune"
    assert payload["runs"][0]["metadata"]["expired_sessions_deleted"] >= 0
    assert "application_id" not in payload["runs"][0]["metadata"]


def test_retention_runs_endpoint_validates_pagination(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "t0ken")
    headers = {"Authorization": "Bearer t0ken"}
    remote = {"REMOTE_ADDR": "203.0.113.9"}

    assert client.get("/api/retention/runs?limit=0", headers=headers, environ_base=remote).status_code == 400
    assert client.get("/api/retention/runs?offset=-1", headers=headers, environ_base=remote).status_code == 400



def test_session_cleanup_failure_is_reported_in_retention_history(monkeypatch):
    from backend.storage import sessions

    monkeypatch.setattr(sessions, "prune_expired", lambda: (_ for _ in ()).throw(OSError()))
    result = retention.prune(days=0, now=NOW)

    assert result["status"] == "partial"
    assert result["session_cleanup_error"] == "OSError"
    events, _ = audit.search({"action": "retention.prune"}, limit=10)
    assert events[0]["outcome"] == "partial"
    assert events[0]["status"] == 207
    assert events[0]["metadata"]["session_cleanup_error"] == "OSError"



def test_retention_failure_alert_is_queued_only_for_partial_runs(monkeypatch):
    queued = []
    monkeypatch.setattr(alerts, "notify_retention_failure", lambda result: queued.append(result))
    completed = {"status": "completed"}
    partial = {"status": "partial", "failed": [{"error": "OSError"}]}

    retention._queue_retention_alert(completed)
    retention._queue_retention_alert(partial)

    assert queued == [partial]
