"""Report upload authentication prefers trusted GitHub OIDC and falls back safely."""

import requests

from backend.repository import __main__ as repository_cli


class Response:
    def __init__(self, status_code, payload=None, text=""):
        self.status_code = status_code
        self.payload = payload or {}
        self.text = text

    def json(self):
        return self.payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


def _set_oidc_environment(monkeypatch):
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.example/oidc")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")


def test_upload_prefers_registered_github_oidc_over_repository_api_token(monkeypatch):
    _set_oidc_environment(monkeypatch)
    calls = []

    def get(url, params, headers, timeout):
        assert params == {"audience": "https://secguard.example"}
        assert headers == {"Authorization": "Bearer request-token"}
        assert timeout == 30
        return Response(200, {"value": "github-oidc-token"})

    def post(url, json, headers, timeout):
        calls.append(headers["Authorization"])
        return Response(201, {"application_id": "app-1"})

    monkeypatch.setattr(repository_cli.requests, "get", get)
    monkeypatch.setattr(repository_cli.requests, "post", post)

    result = repository_cli.upload({"schema": "secguard.repository-report/1"}, "https://secguard.example/", "api-token")

    assert result["application_id"] == "app-1"
    assert calls == ["Bearer github-oidc-token"]


def test_upload_falls_back_to_api_token_when_oidc_identity_is_not_trusted(monkeypatch):
    _set_oidc_environment(monkeypatch)
    calls = []
    statuses = iter((401, 201))

    monkeypatch.setattr(
        repository_cli.requests,
        "get",
        lambda *args, **kwargs: Response(200, {"value": "untrusted-oidc-token"}),
    )

    def post(url, json, headers, timeout):
        calls.append(headers["Authorization"])
        status = next(statuses)
        return Response(status, {"application_id": "app-2"} if status == 201 else {}, "unauthorized")

    monkeypatch.setattr(repository_cli.requests, "post", post)

    result = repository_cli.upload({"schema": "secguard.repository-report/1"}, "https://secguard.example", "valid-api-token")

    assert result["application_id"] == "app-2"
    assert calls == ["Bearer untrusted-oidc-token", "Bearer valid-api-token"]


def test_upload_uses_api_token_when_github_oidc_endpoint_is_unavailable(monkeypatch):
    _set_oidc_environment(monkeypatch)
    calls = []

    def unavailable(*args, **kwargs):
        raise requests.ConnectionError("OIDC endpoint unavailable")

    def post(url, json, headers, timeout):
        calls.append(headers["Authorization"])
        return Response(201, {"application_id": "app-3"})

    monkeypatch.setattr(repository_cli.requests, "get", unavailable)
    monkeypatch.setattr(repository_cli.requests, "post", post)

    result = repository_cli.upload({"schema": "secguard.repository-report/1"}, "https://secguard.example", "api-token")

    assert result["application_id"] == "app-3"
    assert calls == ["Bearer api-token"]


def test_upload_reports_authentication_failure_without_echoing_credentials(monkeypatch):
    _set_oidc_environment(monkeypatch)
    monkeypatch.setattr(
        repository_cli.requests,
        "get",
        lambda *args, **kwargs: Response(200, {"value": "oidc-token"}),
    )
    monkeypatch.setattr(
        repository_cli.requests,
        "post",
        lambda *args, **kwargs: Response(401, text="unauthorized"),
    )

    try:
        repository_cli.upload({"schema": "secguard.repository-report/1"}, "https://secguard.example", "api-token")
    except SystemExit as error:
        assert "HTTP 401" in str(error)
        assert "api-token" not in str(error)
        assert "oidc-token" not in str(error)
    else:
        raise AssertionError("upload should fail when both authentication methods are rejected")
