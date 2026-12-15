"""Focused tests for immutable-subject GitHub session revocation."""

from urllib.parse import parse_qs, urlparse

import pytest

from backend import app as app_module
from backend.config import settings
from backend.security import github_auth
from backend.storage import audit, db, sessions
from tests.test_github_auth import (
    FakeResponse,
    _fake_actions_response,
    _fake_identity_response,
    _fake_workflow_file_response,
    sign_in,
)


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "use_database", lambda: False)
    monkeypatch.setattr(sessions, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(audit, "AUDIT_FILE", tmp_path / "audit.jsonl")
    app_module.app.config.update(TESTING=True)
    return app_module.app.test_client()


@pytest.fixture
def github(monkeypatch):
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        for response in (
            _fake_identity_response(url),
            _fake_actions_response(url),
            _fake_workflow_file_response(method, url),
        ):
            if response is not None:
                return response
        return FakeResponse(404)

    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "client")
    monkeypatch.setattr(settings, "GITHUB_CLIENT_SECRET", "secret")
    monkeypatch.setattr(github_auth, "github_request", fake_request)
    return calls


def test_revoke_all_github_sessions_invalidates_every_session_and_audits(client, github):
    with client:
        sign_in(client)
        with client.session_transaction() as cookie:
            current_sid = cookie["sid"]
        current_user = sessions.get("user", current_sid)
        assert current_user["user_id"] == 1234567
        sessions.put("user", "second-session", current_user)

        response = client.post("/auth/github/sessions/revoke-all")

        assert response.status_code == 200
        assert response.get_json()["revoked_sessions"] == 2
        assert github_auth.current_user() is None
        assert client.get("/api/auth/me").get_json()["authenticated"] is False
        events, total = audit.search(
            {"action": "auth.github.sessions.revoke_all"}, limit=10
        )
        assert total == 1
        assert events[0]["actor"] == "github:1234567"
        assert events[0]["metadata"] == {
            "provider": "github",
            "subject_id": 1234567,
        }


def test_revoke_all_github_sessions_requires_authenticated_subject(client):
    response = client.post("/auth/github/sessions/revoke-all")
    assert response.status_code == 401
