"""GitHub Actions report uploads prefer short-lived OIDC identity."""

from types import SimpleNamespace

from flask import Flask

import pytest

from backend.repository import __main__ as repository_cli
from backend.security.github_oidc import AUDIENCE
from backend.security import auth as auth_module
from backend import route_repositories


def test_oidc_token_uses_the_requested_audience(monkeypatch):
    captured = {}
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.actions.test/request")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")

    def fake_get(url, *, params, headers, timeout):
        captured.update(url=url, params=params, headers=headers, timeout=timeout)
        return SimpleNamespace(json=lambda: {"value": "signed-oidc-token"}, raise_for_status=lambda: None)

    monkeypatch.setattr(repository_cli.requests, "get", fake_get)

    token = repository_cli._oidc_token("https://secguard.example")

    assert token == "signed-oidc-token"
    assert captured["params"] == {"audience": "https://secguard.example"}
    assert captured["headers"] == {"Authorization": "Bearer request-token"}


def test_upload_prefers_oidc_over_configured_api_token(monkeypatch):
    calls = []
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: "short-lived-oidc-token")

    def fake_post(url, *, json, headers, timeout):
        calls.append((url, headers["Authorization"]))
        return SimpleNamespace(status_code=201, json=lambda: {"application_id": "app-1"})

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)

    result = repository_cli.upload({"findings": []}, "https://secguard.example/", "stale-api-token")

    assert result["application_id"] == "app-1"
    assert calls == [("https://secguard.example/api/repository/scans", "Bearer short-lived-oidc-token")]


def test_upload_retries_empty_platform_500_then_returns_persisted_application(monkeypatch):
    calls = []
    delays = []
    responses = [
        SimpleNamespace(status_code=500, text="", headers={}, url="https://secguard.example/api/repository/scans"),
        SimpleNamespace(status_code=201, json=lambda: {"application_id": "app-2"}),
    ]
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: "")
    monkeypatch.setattr(repository_cli.time, "sleep", delays.append)

    def fake_post(url, *, json, headers, timeout):
        calls.append((url, timeout))
        return responses.pop(0)

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)
    result = repository_cli.upload({"findings": []}, "https://secguard.example", "api-token")

    assert result["application_id"] == "app-2"
    assert len(calls) == 2
    assert delays == [5]


@pytest.mark.parametrize(
    "retry_after,expected",
    [("10", 10), ("120", 60), ("0", 1), ("invalid", 5), (None, 5)],
)
def test_upload_retry_delay_honors_bounded_retry_after(retry_after, expected):
    response = SimpleNamespace(headers={"Retry-After": retry_after} if retry_after is not None else {})
    assert repository_cli._upload_retry_delay((5, 10), 0, response) == expected


@pytest.mark.parametrize(
    "code,retry_after",
    [("scan_upload_in_progress", "10"), ("scan_upload_lock_unavailable", "15")],
)
def test_upload_retries_retryable_server_503_and_refreshes_oidc(code, retry_after, monkeypatch):
    tokens = iter(["first-oidc-token", "refreshed-oidc-token"])
    requested = []
    authorizations = []
    delays = []
    responses = [
        SimpleNamespace(
            status_code=503,
            text='{"success":false,"code":"' + code + '"}',
            headers={"Content-Type": "application/json", "Retry-After": retry_after},
            url="https://secguard.example/api/repository/scans",
        ),
        SimpleNamespace(status_code=201, json=lambda: {"application_id": "app-retried-503"}),
    ]
    monkeypatch.setattr(
        repository_cli,
        "_oidc_token",
        lambda audience: requested.append(audience) or next(tokens),
    )
    monkeypatch.setattr(repository_cli.time, "sleep", delays.append)

    def fake_post(url, *, json, headers, timeout):
        authorizations.append(headers["Authorization"])
        return responses.pop(0)

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)

    result = repository_cli.upload({"findings": []}, "https://secguard.example", "must-not-fallback")

    assert result["application_id"] == "app-retried-503"
    assert requested == [AUDIENCE, AUDIENCE]
    assert authorizations == ["Bearer first-oidc-token", "Bearer refreshed-oidc-token"]
    assert delays == [int(retry_after)]


def test_upload_does_not_retry_structured_application_500(monkeypatch):
    calls = []
    delays = []
    response = SimpleNamespace(
        status_code=500,
        text='{"code":"scan_ingest_persist_application_failed"}',
        headers={"Content-Type": "application/json"},
        url="https://secguard.example/api/repository/scans",
    )
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: "")
    monkeypatch.setattr(repository_cli.time, "sleep", delays.append)
    monkeypatch.setattr(
        repository_cli.requests,
        "post",
        lambda *args, **kwargs: calls.append(True) or response,
    )

    with pytest.raises(SystemExit, match="HTTP 500 after 1 attempt"):
        repository_cli.upload({"findings": []}, "https://secguard.example", "api-token")

    assert calls == [True]
    assert delays == []


def test_upload_uses_api_token_only_when_oidc_is_unavailable(monkeypatch):
    calls = []
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: "")

    def fake_post(url, *, json, headers, timeout):
        calls.append(headers["Authorization"])
        return SimpleNamespace(status_code=201, json=lambda: {"application_id": "app-1"})

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)

    repository_cli.upload({"findings": []}, "https://secguard.example", "fallback-api-token")

    assert calls == ["Bearer fallback-api-token"]


def test_upload_does_not_bypass_rejected_oidc_with_api_token(monkeypatch):
    calls = []
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: "untrusted-oidc-token")

    def fake_post(url, *, json, headers, timeout):
        calls.append(headers["Authorization"])
        return SimpleNamespace(status_code=401, text="repository is not trusted", json=lambda: {})

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)

    with pytest.raises(SystemExit, match="HTTP 401"):
        repository_cli.upload({"findings": []}, "https://secguard.example", "fallback-api-token")

    assert calls == ["Bearer untrusted-oidc-token"]



def test_upload_401_explains_that_the_report_was_not_saved(monkeypatch):
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: "untrusted-oidc-token")
    monkeypatch.setattr(
        repository_cli.requests,
        "post",
        lambda *args, **kwargs: SimpleNamespace(
            status_code=401,
            text='{"code":"scan_identity_not_trusted"}',
            json=lambda: {},
        ),
    )

    with pytest.raises(SystemExit, match="Register this exact repository"):
        repository_cli.upload({"findings": []}, "https://secguard.example", "")



def test_upload_requests_fixed_secguard_oidc_audience(monkeypatch):
    requested = []
    monkeypatch.setattr(
        repository_cli,
        "_oidc_token",
        lambda audience: requested.append(audience) or "short-lived-oidc-token",
    )
    monkeypatch.setattr(
        repository_cli.requests,
        "post",
        lambda *args, **kwargs: SimpleNamespace(status_code=201, json=lambda: {"application_id": "app-1"}),
    )

    repository_cli.upload({"findings": []}, "https://secguard.example", "")

    assert requested == [AUDIENCE]


def test_scan_authorization_backend_failure_returns_safe_json(monkeypatch):
    app = Flask(__name__)

    def unavailable(scope):
        raise RuntimeError("sensitive internal detail")

    monkeypatch.setattr(auth_module, "request_is_authorized", unavailable)

    @app.post("/scan")
    @auth_module.require_scope(auth_module.SCAN)
    def scan():
        return {"success": True}

    response = app.test_client().post("/scan")
    assert response.status_code == 503
    assert response.json["code"] == "scan_authorization_unavailable"
    assert "sensitive internal detail" not in response.get_data(as_text=True)


def test_scan_ingest_failure_identifies_safe_persistence_stage(monkeypatch):
    app = Flask(__name__)
    monkeypatch.setattr(auth_module, "request_is_authorized", lambda scope: True)
    monkeypatch.setattr(route_repositories, "apply_current_policy", lambda application: None)
    monkeypatch.setattr(route_repositories.github_auth, "repository_name", lambda application: "acme/api")
    monkeypatch.setattr(route_repositories, "_previous_application", lambda key: None)
    monkeypatch.setattr(route_repositories.alerts, "enabled", lambda: False)
    monkeypatch.setattr(
        route_repositories,
        "save_application",
        lambda application: (_ for _ in ()).throw(RuntimeError("private database detail")),
    )

    class Application:
        id = "application-1"
        repository = {"health": {}}
        security = {"findings": []}

        def update_timestamp(self):
            return None

        def to_dict(self):
            return {
                "id": self.id,
                "platform": "Repository",
                "repository": {"name": "acme/api"},
                "security": self.security,
            }

    monkeypatch.setattr(
        route_repositories,
        "application_from_report",
        lambda payload, existing=None: (Application(), []),
    )
    route_repositories._register_ingest_route(app, SimpleNamespace(MAX_MODEL_BYTES=1024 * 1024))
    response = app.test_client().post("/api/repository/scans", json={"schema": "test"})
    assert response.status_code == 500
    assert response.json["code"] == "scan_ingest_persist_application_failed"
    assert "private database detail" not in response.get_data(as_text=True)


def _repository_upload_report(generated_at, files_scanned):
    return {
        "schema": "secguard.repository-report/1",
        "repository": {"name": "acme/api", "provider": "github", "url": "https://github.com/acme/api"},
        "scan": {"status": "completed"},
        "findings": [],
        "quality": {"findings": []},
        "generated_at": generated_at,
        "statistics": {"files_scanned": files_scanned},
    }


def _repository_upload_client(monkeypatch, records):
    app = Flask(__name__)
    monkeypatch.setattr(auth_module, "request_is_authorized", lambda scope: True)
    monkeypatch.setattr(route_repositories, "apply_current_policy", lambda application: None)
    monkeypatch.setattr(
        route_repositories.github_auth,
        "repository_name",
        lambda application: application["repository"]["repository"]["name"],
    )
    monkeypatch.setattr(route_repositories.alerts, "enabled", lambda: False)
    monkeypatch.setattr(route_repositories.notification_service, "observe_application_scan", lambda *args: None)
    monkeypatch.setattr(route_repositories.ticket_sync, "sync_in_background", lambda *args: None)
    monkeypatch.setattr(
        route_repositories,
        "save_application",
        lambda application: records.__setitem__(application["id"], application),
    )
    monkeypatch.setattr(route_repositories, "save_findings", lambda *args: None)
    monkeypatch.setattr(
        route_repositories,
        "_previous_application",
        lambda key: next(
            (
                record for record in records.values()
                if record["repository"]["repository"]["name"].lower() == key
            ),
            None,
        ),
    )
    route_repositories._register_ingest_route(app, SimpleNamespace(MAX_MODEL_BYTES=1024 * 1024))
    return app.test_client()


def _assert_replayed_upload_is_idempotent(client, records, report, application_id, scan_id, updated_at):
    replay = client.post("/api/repository/scans", json=report)
    assert replay.status_code == 201
    assert replay.json["application_id"] == application_id
    assert records[application_id]["repository"]["scan_id"] == scan_id
    assert records[application_id]["updated_at"] == updated_at
    assert records[application_id]["repository"]["scan_history"] == []


def _assert_new_upload_updates_existing_application(client, records, application_id, created_at):
    second = client.post(
        "/api/repository/scans",
        json=_repository_upload_report("2026-12-14T09:00:00Z", 5),
    )
    assert second.status_code == 201
    assert second.json["application_id"] == application_id
    assert len(records) == 1
    assert records[application_id]["created_at"] == created_at
    assert records[application_id]["repository"]["generated_at"] == "2026-12-14T09:00:00Z"
    assert records[application_id]["repository"]["statistics"]["files_scanned"] == 5


def test_repeated_scan_upload_updates_the_same_application_record(monkeypatch):
    records = {}
    client = _repository_upload_client(monkeypatch, records)
    report = _repository_upload_report("2026-12-14T08:00:00Z", 3)

    first = client.post("/api/repository/scans", json=report)
    assert first.status_code == 201
    application_id = first.json["application_id"]
    created_at = records[application_id]["created_at"]
    scan_id = records[application_id]["repository"]["scan_id"]
    updated_at = records[application_id]["updated_at"]

    _assert_replayed_upload_is_idempotent(client, records, report, application_id, scan_id, updated_at)
    _assert_new_upload_updates_existing_application(client, records, application_id, created_at)

def test_repository_scan_summary_reads_persisted_scan_and_security_fields():
    application = {
        "id": "app-1",
        "updated_at": "2026-12-14T09:00:00Z",
        "status": "analyzed",
        "repository": {
            "scan": {"status": "completed", "coverage": {"dependencies": 8}},
            "maintainability": {"rating": 4.1},
            "health": {"overall": {"score": 93}},
        },
        "security": {
            "severity_counts": {"critical": 0, "high": 1, "medium": 2, "low": 0},
            "total_findings": 3,
            "risk_grade": "D",
        },
    }

    summary = route_repositories._scan_summary(application)

    assert summary["scan"]["status"] == "completed"
    assert summary["scan"]["coverage"]["dependencies"] == 8
    assert summary["maintainability"]["rating"] == 4.1
    assert summary["severity_counts"]["high"] == 1
    assert summary["total_findings"] == 3
    assert summary["risk_grade"] == "D"
    assert summary["health"]["overall"]["score"] == 93

def test_upload_retries_read_timeout_then_succeeds(monkeypatch):
    calls = []
    delays = []
    outcomes = [
        repository_cli.requests.ReadTimeout("server accepted the body but did not answer"),
        SimpleNamespace(status_code=201, json=lambda: {"application_id": "app-timeout-retry"}),
    ]
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: "trusted-oidc-token")
    monkeypatch.setattr(repository_cli.time, "sleep", delays.append)

    def fake_post(url, *, json, headers, timeout):
        calls.append({"url": url, "timeout": timeout, "authorization": headers["Authorization"]})
        outcome = outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)

    result = repository_cli.upload({"findings": []}, "https://secguard.example", "")

    assert result["application_id"] == "app-timeout-retry"
    assert len(calls) == 2
    assert all(call["timeout"] == (15, 180) for call in calls)
    assert all(call["authorization"] == "Bearer trusted-oidc-token" for call in calls)
    assert delays == [5]


def test_upload_retries_connection_reset_then_succeeds(monkeypatch):
    calls = []
    delays = []
    outcomes = [
        repository_cli.requests.ConnectionError("connection reset by peer"),
        repository_cli.requests.ConnectionError("gateway closed the connection"),
        SimpleNamespace(status_code=201, json=lambda: {"application_id": "app-connection-retry"}),
    ]
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: "")
    monkeypatch.setattr(repository_cli.time, "sleep", delays.append)

    def fake_post(*args, **kwargs):
        calls.append(kwargs["timeout"])
        outcome = outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)

    result = repository_cli.upload({"findings": []}, "https://secguard.example", "api-token")

    assert result["application_id"] == "app-connection-retry"
    assert calls == [(15, 180)] * 3
    assert delays == [5, 10]


def test_upload_exhausted_timeouts_explain_that_report_artifact_is_retained(monkeypatch):
    delays = []
    calls = []
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: "")
    monkeypatch.setattr(repository_cli.time, "sleep", delays.append)

    def fake_post(*args, **kwargs):
        calls.append(kwargs["timeout"])
        raise repository_cli.requests.ReadTimeout("read timeout")

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)

    with pytest.raises(SystemExit, match="retained in the secguard-report GitHub Actions artifact"):
        repository_cli.upload({"findings": []}, "https://secguard.example", "api-token")

    assert len(calls) == 7
    assert calls == [(15, 180)] * 7
    assert delays == [5, 10, 20, 30, 30, 30]

def test_identical_upload_is_reported_as_replay_without_history_side_effects(monkeypatch):
    from backend.repository.ingest import application_from_report

    report = {
        "schema": "secguard.repository-report/1",
        "repository": {"name": "acme/replay", "provider": "github", "url": "https://github.com/acme/replay"},
        "scan": {"status": "completed"},
        "findings": [],
        "quality": {"findings": []},
        "generated_at": "2026-12-15T05:00:00Z",
    }

    first, _ = application_from_report(report)
    stored = first.to_dict()
    # Simulate the receipt after both application and finding writes completed.
    stored["repository"]["upload_complete"] = True
    replay, _ = application_from_report(report, stored)

    assert replay.repository["_upload_replay"] is True
    assert replay.repository["scan_id"] == stored["repository"]["scan_id"]
    assert replay.repository["scan_history"] == stored["repository"]["scan_history"]
    assert replay.repository["upload_fingerprint"] == stored["repository"]["upload_fingerprint"]

def test_upload_ingest_returns_retryable_503_when_identical_report_is_in_flight(monkeypatch):
    from contextlib import contextmanager

    app = Flask(__name__)

    @contextmanager
    def busy_lock(_fingerprint):
        yield False

    monkeypatch.setattr(auth_module, "request_is_authorized", lambda scope: True)
    monkeypatch.setattr(route_repositories, "report_upload_lock", busy_lock)
    route_repositories._register_ingest_route(app, SimpleNamespace(MAX_MODEL_BYTES=1024 * 1024))

    response = app.test_client().post(
        "/api/repository/scans",
        json={"schema": "secguard.repository-report/1"},
    )

    assert response.status_code == 503
    assert response.headers["Retry-After"] == "10"
    assert response.json["code"] == "scan_upload_in_progress"


def test_completed_upload_is_marked_replay_safe_only_after_findings_persist(monkeypatch):
    from backend import route_repositories

    application_writes = []
    finding_writes = []
    monkeypatch.setattr(
        route_repositories,
        "save_application",
        lambda record: application_writes.append({
            "id": record["id"],
            "repository": record["repository"].copy(),
        }),
    )
    monkeypatch.setattr(route_repositories, "save_findings", lambda application_id, findings: finding_writes.append(application_id))

    class Application:
        id = "app-receipt"
        repository = {"upload_complete": False}

        def to_dict(self):
            return {"id": self.id, "repository": self.repository}

    application = Application()
    assert route_repositories._persist_repository_scan(application, []) == ("", None)

    assert len(application_writes) == 2
    assert application_writes[0]["repository"]["upload_complete"] is False
    assert finding_writes == ["app-receipt"]
    assert application_writes[1]["repository"]["upload_complete"] is True

def test_upload_ingest_returns_retryable_503_when_lock_backend_is_unavailable(monkeypatch):
    from backend.storage.repository_upload_lock import ReportUploadLockUnavailable

    app = Flask(__name__)

    def unavailable(_fingerprint):
        raise ReportUploadLockUnavailable("private database detail")

    monkeypatch.setattr(auth_module, "request_is_authorized", lambda scope: True)
    monkeypatch.setattr(route_repositories, "report_upload_lock", unavailable)
    route_repositories._register_ingest_route(app, SimpleNamespace(MAX_MODEL_BYTES=1024 * 1024))

    response = app.test_client().post(
        "/api/repository/scans",
        json={"schema": "secguard.repository-report/1"},
    )

    assert response.status_code == 503
    assert response.headers["Retry-After"] == "15"
    assert response.json["code"] == "scan_upload_lock_unavailable"
    assert "private database detail" not in response.get_data(as_text=True)


def test_upload_ingest_rejects_non_json_fingerprint_values_as_bad_reports(monkeypatch):
    app = Flask(__name__)
    calls = []
    monkeypatch.setattr(auth_module, "request_is_authorized", lambda scope: True)
    monkeypatch.setattr(
        route_repositories,
        "report_upload_lock",
        lambda fingerprint: calls.append(fingerprint),
    )
    route_repositories._register_ingest_route(app, SimpleNamespace(MAX_MODEL_BYTES=1024 * 1024))

    response = app.test_client().post(
        "/api/repository/scans",
        data='{"schema":"secguard.repository-report/1","score":NaN}',
        content_type="application/json",
    )

    assert response.status_code == 400
    assert calls == []

def test_upload_refreshes_short_lived_oidc_token_after_transient_timeout(monkeypatch):
    requested_audiences = []
    authorizations = []
    delays = []
    tokens = iter(["first-oidc-token", "refreshed-oidc-token"])
    monkeypatch.setattr(
        repository_cli,
        "_oidc_token",
        lambda audience: requested_audiences.append(audience) or next(tokens),
    )
    monkeypatch.setattr(repository_cli.time, "sleep", delays.append)

    def fake_post(url, *, json, headers, timeout):
        authorizations.append(headers["Authorization"])
        if len(authorizations) == 1:
            raise repository_cli.requests.ReadTimeout("first request took too long")
        return SimpleNamespace(status_code=201, json=lambda: {"application_id": "app-refreshed-oidc"})

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)

    result = repository_cli.upload({"findings": []}, "https://secguard.example", "must-not-fallback")

    assert result["application_id"] == "app-refreshed-oidc"
    assert requested_audiences == [AUDIENCE, AUDIENCE]
    assert authorizations == ["Bearer first-oidc-token", "Bearer refreshed-oidc-token"]
    assert delays == [5]


def test_upload_never_falls_back_to_api_token_when_oidc_refresh_fails(monkeypatch):
    calls = []
    tokens = iter(["first-oidc-token", ""])
    delays = []
    monkeypatch.setattr(repository_cli, "_oidc_token", lambda audience: next(tokens))
    monkeypatch.setattr(repository_cli.time, "sleep", delays.append)

    def fake_post(*args, **kwargs):
        calls.append(kwargs["headers"]["Authorization"])
        raise repository_cli.requests.ReadTimeout("temporary timeout")

    monkeypatch.setattr(repository_cli.requests, "post", fake_post)

    with pytest.raises(SystemExit, match="Could not refresh the short-lived GitHub OIDC upload identity"):
        repository_cli.upload({"findings": []}, "https://secguard.example", "must-not-fallback")

    assert calls == ["Bearer first-oidc-token"]
    assert delays == [5]

def test_upload_ingest_does_not_mislabel_processing_errors_as_lock_failures(monkeypatch):
    from contextlib import contextmanager

    app = Flask(__name__)

    @contextmanager
    def acquired_lock(_fingerprint):
        yield True

    def fail_processing(_payload):
        raise RuntimeError("application processing failed")

    monkeypatch.setattr(auth_module, "request_is_authorized", lambda scope: True)
    monkeypatch.setattr(route_repositories, "report_upload_lock", acquired_lock)
    monkeypatch.setattr(route_repositories, "_process_repository_scan_upload", fail_processing)
    route_repositories._register_ingest_route(app, SimpleNamespace(MAX_MODEL_BYTES=1024 * 1024))

    response = app.test_client().post(
        "/api/repository/scans",
        json={"schema": "secguard.repository-report/1"},
    )

    assert response.status_code == 500
    assert response.json is None or response.json.get("code") != "scan_upload_lock_unavailable"
