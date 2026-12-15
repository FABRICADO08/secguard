from backend.storage import db
from backend.storage.repository_upload_lock import report_upload_lock


class _FakePostgresState:
    def __init__(self):
        self.locked = False
        self.queries = []
        self.connections = []


class _FakeCursor:
    def __init__(self, state):
        self.state = state
        self.value = False

    def execute(self, sql, params):
        self.state.queries.append((sql, params))
        if "pg_try_advisory_lock" in sql:
            self.value = not self.state.locked
            self.state.locked = True if self.value else self.state.locked
        elif "pg_advisory_unlock" in sql:
            self.value = self.state.locked
            self.state.locked = False

    def fetchone(self):
        return (self.value,)


class _FakeConnection:
    def __init__(self, state):
        self.closed = False
        self.cursor_instance = _FakeCursor(state)

    def cursor(self):
        return self.cursor_instance

    def commit(self):
        return None

    def close(self):
        self.closed = True


def _postgres_connection_factory(state):
    def connect():
        connection = _FakeConnection(state)
        state.connections.append(connection)
        return connection
    return connect


def _attempt_nested_lock(fingerprint):
    with report_upload_lock(fingerprint) as first:
        with report_upload_lock(fingerprint) as second:
            return first, second


def test_local_report_lock_rejects_concurrent_duplicate_and_releases_afterward(monkeypatch):
    monkeypatch.setattr(db, "use_database", lambda: False)
    fingerprint = "a" * 64

    first, second = _attempt_nested_lock(fingerprint)

    assert first is True
    assert second is False
    with report_upload_lock(fingerprint) as retry:
        assert retry is True


def _assert_postgres_lock_connections_closed(state):
    assert state.locked is False
    assert len(state.connections) == 2
    assert all(connection.closed for connection in state.connections)


def _assert_postgres_lock_queries_balanced(state):
    lock_queries = [sql for sql, _ in state.queries if "pg_try_advisory_lock" in sql]
    unlock_queries = [sql for sql, _ in state.queries if "pg_advisory_unlock" in sql]
    assert len(lock_queries) == 2
    assert len(unlock_queries) == 1


def test_postgres_report_lock_is_shared_across_connections_and_released(monkeypatch):
    state = _FakePostgresState()
    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(db, "_connect", _postgres_connection_factory(state))

    first, second = _attempt_nested_lock("b" * 64)

    assert first is True
    assert second is False
    _assert_postgres_lock_connections_closed(state)
    _assert_postgres_lock_queries_balanced(state)


def test_postgres_connection_failure_is_classified_as_lock_unavailable(monkeypatch):
    import pytest

    from backend.storage.repository_upload_lock import ReportUploadLockUnavailable

    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(db, "_connect", lambda: _raise_connection_error())

    with pytest.raises(ReportUploadLockUnavailable) as error:
        with report_upload_lock("c" * 64):
            pytest.fail("the lock must not be granted without Postgres")

    assert isinstance(error.value.__cause__, ConnectionError)
    assert "private connection details" not in str(error.value)


def _raise_connection_error():
    raise ConnectionError("private connection details")
