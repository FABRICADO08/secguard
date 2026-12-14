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
        lambda payload: (Application(), []),
    )
    route_repositories._register_ingest_route(app, SimpleNamespace(MAX_MODEL_BYTES=1024 * 1024))
    response = app.test_client().post("/api/repository/scans", json={"schema": "test"})
    assert response.status_code == 500
    assert response.json["code"] == "scan_ingest_persist_application_failed"
    assert "private database detail" not in response.get_data(as_text=True)
