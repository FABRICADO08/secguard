"""Tests for shared-session revocation by immutable provider subject."""

import pytest

from backend.storage import sessions


def test_file_store_revokes_only_matching_github_subject(tmp_path, monkeypatch):
    monkeypatch.setattr(sessions, "SESSIONS_DIR", tmp_path)
    monkeypatch.setattr(sessions.db, "use_database", lambda: False)
    sessions.put("user", "session-one", {"user_id": 101, "expires": 4_000_000_000})
    sessions.put("user", "session-two", {"user_id": 101, "expires": 4_000_000_000})
    sessions.put("user", "other-user", {"user_id": 202, "expires": 4_000_000_000})

    assert sessions.delete_user_sessions(101) == 2
    assert sessions.get("user", "session-one") is None
    assert sessions.get("user", "session-two") is None
    assert sessions.get("user", "other-user")["user_id"] == 202


def test_file_store_rejects_ambiguous_or_invalid_provider_subject(tmp_path, monkeypatch):
    monkeypatch.setattr(sessions, "SESSIONS_DIR", tmp_path)
    monkeypatch.setattr(sessions.db, "use_database", lambda: False)
    for value in (0, -1, True, "101", None):
        with pytest.raises(ValueError, match="positive immutable provider subject"):
            sessions.delete_user_sessions(value)
