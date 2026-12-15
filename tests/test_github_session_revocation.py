"""Focused tests for immutable-subject GitHub session revocation."""

import time

import pytest

from backend import app as app_module
from backend.security import github_auth
from backend.storage import audit, db, sessions


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "use_database", lambda: False)
    monkeypatch.setattr(sessions, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(audit, "AUDIT_FILE", tmp_path / "audit.jsonl")
    app_module.app.config.update(TESTING=True)
    return app_module.app.test_client()


def _user_payload():
    user = github_auth.GitHubUser(
        login="octo",
        name="Octo Cat",
        avatar_url="",
        token="gho-test",
        user_id=1234567,
        expires=time.time() + 3600,
    )
    return github_auth._encode(user)


def test_revoke_all_github_sessions_invalidates_every_session_and_audits(client):
    with client:
        sessions.put("user", "current-session", _user_payload())
        sessions.put("user", "second-session", _user_payload())
        with client.session_transaction() as cookie:
            cookie["sid"] = "current-session"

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
