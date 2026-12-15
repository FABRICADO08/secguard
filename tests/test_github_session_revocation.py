"""Focused tests for immutable-subject GitHub session revocation."""

from tests.test_github_auth import sign_in

from backend.security import github_auth
from backend.storage import audit, sessions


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
