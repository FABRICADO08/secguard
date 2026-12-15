from backend.storage import db
from backend.storage.repository_upload_lock import report_upload_lock


def test_local_report_lock_rejects_concurrent_duplicate_and_releases_afterward(monkeypatch):
    monkeypatch.setattr(db, "use_database", lambda: False)
    fingerprint = "a" * 64

    with report_upload_lock(fingerprint) as first:
        assert first is True
        with report_upload_lock(fingerprint) as second:
            assert second is False

    with report_upload_lock(fingerprint) as retry:
        assert retry is True


def test_postgres_report_lock_is_shared_across_connections_and_released(monkeypatch):
    state = {"locked": False, "queries": []}

    class Cursor:
        def execute(self, sql, params):
            state["queries"].append((sql, params))
            if "pg_try_advisory_lock" in sql:
                self.value = not state["locked"]
                state["locked"] = True if self.value else state["locked"]
            elif "pg_advisory_unlock" in sql:
                self.value = state["locked"]
                state["locked"] = False

        def fetchone(self):
            return (self.value,)

    class Connection:
        def __init__(self):
            self.closed = False
            self.cursor_instance = Cursor()

        def cursor(self):
            return self.cursor_instance

        def commit(self):
            return None

        def close(self):
            self.closed = True

    connections = []

    def connect():
        connection = Connection()
        connections.append(connection)
        return connection

    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(db, "_connect", connect)
    fingerprint = "b" * 64

    with report_upload_lock(fingerprint) as first:
        assert first is True
        with report_upload_lock(fingerprint) as second:
            assert second is False

    assert state["locked"] is False
    assert len(connections) == 2
    assert all(connection.closed for connection in connections)
    assert sum("pg_try_advisory_lock" in sql for sql, _ in state["queries"]) == 2
    assert sum("pg_advisory_unlock" in sql for sql, _ in state["queries"]) == 1

def test_postgres_connection_failure_is_classified_as_lock_unavailable(monkeypatch):
    import pytest

    from backend.storage.repository_upload_lock import (
        ReportUploadLockUnavailable,
    )

    monkeypatch.setattr(db, "use_database", lambda: True)

    def unavailable():
        raise ConnectionError("private connection details")

    monkeypatch.setattr(db, "_connect", unavailable)

    with pytest.raises(ReportUploadLockUnavailable) as error:
        with report_upload_lock("c" * 64):
            pytest.fail("the lock must not be granted without Postgres")

    assert isinstance(error.value.__cause__, ConnectionError)
    assert "private connection details" not in str(error.value)
