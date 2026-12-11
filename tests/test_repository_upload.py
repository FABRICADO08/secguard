"""GitHub Actions report uploads prefer short-lived OIDC identity."""

from types import SimpleNamespace

import pytest

from backend.repository import __main__ as repository_cli
from backend.security.github_oidc import AUDIENCE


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
