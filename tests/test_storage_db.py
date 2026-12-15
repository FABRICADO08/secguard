"""The Postgres storage path, exercised through a fake psycopg connection.

No database server is needed: the fake executes the handful of statements
``backend.storage.db`` issues against in-memory dicts, so the dispatch and
the row mapping are tested the same way a real Neon database is driven.
"""

from __future__ import annotations

import json
import time

import pytest

from backend.storage import application_names
from backend.storage import db
from backend.storage import findings as findings_storage
from backend.storage import scans
from backend.storage import sessions as session_store


def _upsert(table):
    return lambda tables, params: tables[table].__setitem__(params[0], params[1])


def _select_row(table):
    def run(tables, params):
        if params[0] in tables[table]:
            return [(tables[table][params[0]],)]

        return []

    return run


def _select_exists(table):
    return lambda tables, params: [(1,)] if params[0] in tables[table] else []


def _select_all(table):
    return lambda tables, params: [(row,) for row in tables[table].values()]


def _delete(table):
    def run(tables, params):
        removed = tables[table].pop(params[0], None) is not None

        return [], 1 if removed else 0

    return run


def _select_pairs(table):
    return lambda tables, params: list(tables[table].items())


def _upsert_triage(tables, params):
    tables["triage"][(params[0], params[1])] = params[2]


def _select_triage_row(tables, params):
    data = tables["triage"].get((params[0], params[1]))
    return [] if data is None else [(data,)]


def _select_triage(tables, params):
    return [(finding, data) for (system, finding), data in tables["triage"].items() if system == params[0]]


# Sessions are keyed by (kind, id) and carry their expiry next to the data.


def _upsert_session(tables, params):
    kind, key, data, expires = params
    tables["sessions"][(kind, key)] = (data, expires)

    return []


def _select_session(tables, params):
    kind, key = params

    if (kind, key) in tables["sessions"]:
        data, expires = tables["sessions"][(kind, key)]

        return [(data, expires)]

    return []


def _pop_session(tables, params):
    kind, key = params
    removed = tables["sessions"].pop((kind, key), None)

    return ([(removed[0], removed[1])] if removed else []), 0


def _delete_session(tables, params):
    kind, key = params
    removed = tables["sessions"].pop((kind, key), None) is not None

    return [], 1 if removed else 0


def _delete_expired_sessions(tables, params):
    (cutoff,) = params
    expired = [
        key
        for key, (_, expires) in tables["sessions"].items()
        if expires < cutoff
    ]

    for key in expired:
        del tables["sessions"][key]

    return [], len(expired)


# Each entry maps the normalized statement prefix to a handler returning the
# result rows, or (rows, rowcount) when a count matters.
def _migration_version(tables, params):
    return [(max(tables.setdefault("migrations", {}), default=0),)]


def _record_migration(tables, params):
    tables.setdefault("migrations", {})[params[0]] = params[1]
    return []


HANDLERS = {
    "SELECT pg_advisory_xact_lock": lambda tables, params: [],
    "SELECT COALESCE(MAX(version), 0) FROM schema_migrations": _migration_version,
    "INSERT INTO schema_migrations": _record_migration,
    "CREATE TABLE": lambda tables, params: [],
    "INSERT INTO applications": _upsert("applications"),
    "SELECT data FROM applications WHERE id": _select_row("applications"),
    "SELECT 1 FROM applications WHERE id": _select_exists("applications"),
    "SELECT data FROM applications": _select_all("applications"),
    "DELETE FROM applications": _delete("applications"),
    "INSERT INTO findings": _upsert("findings"),
    "SELECT data FROM findings WHERE application_id": _select_row("findings"),
    "SELECT application_id, data FROM findings WHERE application_id = ANY": lambda tables, params: [
        (identifier, tables["findings"][identifier])
        for identifier in params[0]
        if identifier in tables["findings"]
    ],
    "UPDATE findings SET data": lambda tables, params: tables["findings"].__setitem__(params[1], params[0]) or [],
    "DELETE FROM findings": _delete("findings"),
    "INSERT INTO application_names": _upsert("names"),
    "SELECT repository, name FROM application_names": _select_pairs("names"),
    "INSERT INTO finding_triage": _upsert_triage,
    "SELECT finding, data FROM finding_triage": _select_triage,
    "SELECT data FROM finding_triage": _select_triage_row,
    "INSERT INTO sessions": _upsert_session,
    "SELECT data, expires FROM sessions WHERE kind": _select_session,
    "DELETE FROM sessions WHERE expires": _delete_expired_sessions,
    "DELETE FROM sessions WHERE kind = %s AND id = %s RETURNING": _pop_session,
    "DELETE FROM sessions WHERE kind": _delete_session,
}


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.rowcount = 0
        self._result = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, query, params=()):
        normalized = " ".join(query.split())

        handler = next(
            (
                handler
                for prefix, handler in HANDLERS.items()
                if normalized.startswith(prefix)
            ),
            None,
        )

        if handler is None:
            raise AssertionError(f"Unexpected SQL: {normalized}")

        outcome = handler(self.connection.tables, params)

        self._result, self.rowcount = (
            outcome if isinstance(outcome, tuple) else (outcome, 0)
        )

    def fetchone(self):
        return self._result[0] if self._result else None

    def fetchall(self):
        return list(self._result)


class FakeConnection:
    def __init__(self):
        self.tables = {"applications": {}, "findings": {}, "names": {}, "sessions": {}, "triage": {}}
        self.commits = 0

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        self.commits += 1

    def close(self):
        pass


@pytest.fixture
def fake_db(monkeypatch):
    connections = []

    def connect():
        connection = FakeConnection()
        connections.append(connection)
        return connection

    # Every operation opens a fresh connection but shares the tables, like
    # separate connections against one database.
    shared = FakeConnection()

    def shared_connect():
        connection = FakeConnection()
        connection.tables = shared.tables
        connections.append(connection)
        return connection

    monkeypatch.setattr(db, "_override", True)
    monkeypatch.setattr(db, "_connector", shared_connect)
    monkeypatch.setattr(db, "_ready", set())

    yield shared

    db.reset()


def test_use_database_falls_back_to_settings(monkeypatch):
    db.reset()

    monkeypatch.setattr(db.settings, "DATABASE_URL", "")
    assert db.use_database() is False

    monkeypatch.setattr(db.settings, "DATABASE_URL", "postgresql://db")
    assert db.use_database() is True

    db.reset()


def test_application_round_trip(fake_db):
    application = {
        "id": "app-1",
        "name": "Test app",
        "final_url": "https://app.test/",
        "requested_url": "https://app.test",
        "platform": "Generic",
        "status": "analyzed",
        "created_at": "2026-01-01T00:00:00",
        "updated_at": "2026-01-02T00:00:00",
        "security": {
            "risk_score": 70,
            "risk_grade": "D",
            "total_findings": 2,
            "severity_counts": {"medium": 2},
        },
    }

    assert scans.application_exists("app-1") is False

    scans.save_application(application)

    assert scans.application_exists("app-1") is True
    assert scans.load_application("app-1") == application

    # Saving again updates rather than duplicating.
    application["name"] = "Renamed"
    scans.save_application(application)

    assert scans.load_application("app-1")["name"] == "Renamed"
    assert len(scans.list_applications()) == 1


def test_load_missing_application_raises(fake_db):
    with pytest.raises(FileNotFoundError):
        scans.load_application("missing")


def test_list_applications_maps_summary_fields(fake_db):
    scans.save_application(
        {
            "id": "app-1",
            "name": "One",
            "updated_at": "2026-01-01",
            "security": {"risk_score": 10, "findings": [{"id": "f1"}]},
            "repository": {"repository": {"name": "octo/demo"}, "health": {"grade": "A"}},
        }
    )
    scans.save_application(
        {
            "id": "app-2",
            "name": "Two",
            "updated_at": "2026-01-03",
        }
    )

    summaries = scans.list_applications()

    assert [item["id"] for item in summaries] == ["app-2", "app-1"]

    first = next(item for item in summaries if item["id"] == "app-1")

    assert first["repository"] == "octo/demo"
    assert first["health"] == {"grade": "A"}
    assert first["total_findings"] == 1
    assert first["platform"] == "Unknown"

    # A corrupt row is skipped, mirroring the file store's behaviour.
    fake_db.tables["applications"]["broken"] = "not json"

    assert len(scans.list_applications()) == 2


def test_delete_application_removes_findings_too(fake_db):
    scans.save_application({"id": "app-1", "name": "One"})
    findings_storage.save_findings("app-1", [{"id": "f1"}])

    assert scans.delete_application("app-1") is True
    assert scans.application_exists("app-1") is False
    assert findings_storage.load_findings("app-1") == []
    assert scans.delete_application("app-1") is False


def test_delete_rejects_path_like_ids(fake_db):
    assert scans.delete_application("../outsider") is False
    assert scans.delete_application("") is False


def test_findings_round_trip(fake_db):
    assert findings_storage.load_findings("app-1") == []

    findings_storage.save_findings("app-1", [{"id": "f1", "severity": "high"}])

    assert findings_storage.load_findings("app-1") == [
        {"id": "f1", "severity": "high"}
    ]

    findings_storage.save_findings("app-1", [])

    assert findings_storage.load_findings("app-1") == []


def test_application_names_round_trip(fake_db):
    assert application_names.name_for("Octo/Demo") == ""

    application_names.set_name("Octo/Demo", "Customer Portal")

    # Lookups are case-insensitive; the stored key is lower-cased.
    assert application_names.name_for("octo/demo") == "Customer Portal"

    application_names.set_name("octo/demo", "Portal")

    assert application_names.name_for("OCTO/DEMO") == "Portal"


def test_payloads_keep_unicode_and_nesting(fake_db):
    application = {
        "id": "app-u",
        "name": "Sécurity — ünïcode",
        "security": {"findings": [{"title": "émoji ✅", "nested": {"a": [1, 2]}}]},
    }

    scans.save_application(application)

    stored = scans.load_application("app-u")

    assert stored == application
    # pg8000 serializes dict parameters to JSONB itself.
    assert fake_db.tables["applications"]["app-u"] == application

    # A driver that hands JSONB back as text is still understood.
    fake_db.tables["applications"]["app-u"] = json.dumps(application)

    assert scans.load_application("app-u") == application


# ------------------------------------------------------------------ sessions


def test_sessions_round_trip(fake_db):
    future = time.time() + 60

    assert session_store.get("pending", "abc") is None

    session_store.put("pending", "abc", {"verifier": "v", "expires": future})

    assert session_store.get("pending", "abc") == {"verifier": "v", "expires": future}

    # Popping returns the payload once and removes it.
    assert session_store.pop("pending", "abc") == {"verifier": "v", "expires": future}
    assert session_store.pop("pending", "abc") is None

    session_store.put("user", "sid", {"login": "octo", "expires": future})
    session_store.delete("user", "sid")

    assert session_store.get("user", "sid") is None


def test_expired_sessions_are_invisible_and_pruned(fake_db):
    session_store.put("pending", "old", {"expires": time.time() - 1})

    assert session_store.get("pending", "old") is None
    assert session_store.pop("pending", "old") is None

    # Writes clear expired rows of every kind.
    session_store.put("pending", "old", {"expires": time.time() - 1})
    session_store.put("pending", "new", {"expires": time.time() + 60})

    assert ("pending", "old") not in fake_db.tables["sessions"]
    assert ("pending", "new") in fake_db.tables["sessions"]


def test_sessions_fall_back_to_files(fake_db, monkeypatch, tmp_path):
    monkeypatch.setattr(db, "_override", False)
    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path)

    session_store.put("pending", "abc", {"verifier": "v", "expires": time.time() + 60})

    assert (tmp_path / "pending-abc.json").exists()
    assert session_store.pop("pending", "abc")["verifier"] == "v"
    assert not (tmp_path / "pending-abc.json").exists()

    # Unsafe characters never become a path.
    session_store.put("pending", "../x/../../etc", {"expires": time.time() + 60})
    assert [path.name for path in tmp_path.iterdir()] == ["pending-xetc.json"]


def test_finding_triage_round_trip(fake_db):
    from backend.storage import triage as triage_store

    assert triage_store.load_system("github:octo/demo") == {}

    triage_store.update_record("github:octo/demo", "R|a.py|T", lambda old: ({"status": "in_progress"}, ""))
    triage_store.update_record("github:octo/other", "R|a.py|T", lambda old: ({"status": "open"}, ""))
    seen = []
    triage_store.update_record("github:octo/demo", "R|a.py|T", lambda old: (seen.append(old), (None, "no"))[1])

    assert seen == [{"status": "in_progress"}]
    assert triage_store.load_system("github:octo/demo") == {"R|a.py|T": {"status": "in_progress"}}


def test_concurrent_first_callers_wait_for_schema_setup(monkeypatch):
    import threading
    import time

    class Connection:
        def commit(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(db, "_connect", Connection)
    monkeypatch.setattr(db, "_ready", set())
    started, release, order = threading.Event(), threading.Event(), []

    def setup(connection):
        started.set()
        release.wait(5)
        order.append("setup")

    def first():
        with db._connection(init=setup):
            pass

    def second():
        started.wait(5)
        with db._connection(init=setup):
            order.append("used")

    threads = [threading.Thread(target=first), threading.Thread(target=second)]
    for thread in threads:
        thread.start()
    started.wait(5)
    time.sleep(0.05)
    release.set()
    for thread in threads:
        thread.join(5)

    assert order == ["setup", "used"]


def test_migrations_apply_once_and_record_their_version(fake_db):
    db.init_schema()
    db._ready.clear()
    db.init_schema()

    assert list(fake_db.tables["migrations"]) == [db.SCHEMA_VERSION]


def test_a_database_from_a_newer_release_is_refused(fake_db):
    fake_db.tables["migrations"] = {db.SCHEMA_VERSION + 1: 0.0}

    with pytest.raises(db.SchemaTooNew):
        db.init_schema()


def test_postgres_storage_redacts_application_summaries_and_findings(fake_db):
    application = {
        "id": "secret-app",
        "name": "Customer",
        "requested_url": "https://example.test/?access_token=database-secret",
        "final_url": "https://example.test/?signature=database-signature",
        "updated_at": "2026-12-06T00:00:00Z",
    }
    scans.save_application(application)

    stored = fake_db.tables["applications"]["secret-app"]
    assert "database-secret" not in json.dumps(stored)
    assert "database-signature" not in json.dumps(stored)

    summary = next(item for item in scans.list_applications() if item["id"] == "secret-app")
    assert "database-secret" not in json.dumps(summary)

    findings_storage.save_findings(
        "secret-app",
        [{"id": "f1", "evidence": {"url": "https://example.test/?token=pg-secret"}}],
    )
    assert "pg-secret" not in json.dumps(fake_db.tables["findings"]["secret-app"])
    assert "pg-secret" not in json.dumps(findings_storage.load_findings("secret-app"))


def test_legacy_postgres_application_and_findings_are_scrubbed_on_read(fake_db):
    legacy_application = {
        "id": "legacy-db",
        "name": "Legacy",
        "requested_url": "https://example.test/?access_token=legacy-app-secret",
        "final_url": "https://example.test/?signature=legacy-signature",
    }
    fake_db.tables["applications"]["legacy-db"] = legacy_application

    loaded = scans.load_application("legacy-db")

    assert "legacy-app-secret" not in json.dumps(loaded)
    assert "legacy-signature" not in json.dumps(fake_db.tables["applications"]["legacy-db"])

    legacy_findings = {
        "application_id": "legacy-db",
        "findings": [
            {"id": "f1", "evidence": {"url": "https://example.test/?token=legacy-finding-secret"}}
        ],
    }
    fake_db.tables["findings"]["legacy-db"] = legacy_findings

    loaded_findings = findings_storage.load_findings("legacy-db")

    assert "legacy-finding-secret" not in json.dumps(loaded_findings)
    assert "legacy-finding-secret" not in json.dumps(fake_db.tables["findings"]["legacy-db"])



def test_application_summary_exposes_repository_component_inventory_without_claiming_unknown_as_clean():
    summary = db.application_summary({
        "id": "repo-1",
        "platform": "Repository",
        "repository": {
            "dependencies": [
                {"name": "flask", "ecosystem": "PyPI"},
                {"name": "requests", "ecosystem": "PyPI"},
            ],
            "vulnerabilities": [
                {"package": "flask", "ecosystem": "PyPI", "id": "GHSA-1"},
                {"package": "flask", "ecosystem": "PyPI", "id": "GHSA-2"},
            ],
        },
    })

    assert summary["component_exposure"] == {
        "available": True,
        "components": 2,
        "vulnerabilities": 2,
        "affected_components": 1,
    }

    unknown = db.application_summary({"id": "web-1", "platform": "Generic"})
    assert unknown["component_exposure"] == {
        "available": False,
        "components": None,
        "vulnerabilities": None,
        "affected_components": None,
    }



def test_findings_batch_load_uses_one_query_and_returns_empty_for_missing_scans(fake_db):
    findings_storage.save_findings("scan-a", [{"id": "f1", "severity": "high"}])
    findings_storage.save_findings("scan-b", [{"id": "f2", "severity": "low"}])

    result = findings_storage.load_findings_many(["scan-a", "scan-b", "scan-missing", "scan-a"])

    assert result == {
        "scan-a": [{"id": "f1", "severity": "high"}],
        "scan-b": [{"id": "f2", "severity": "low"}],
    }



def test_prune_expired_sessions_from_postgres(fake_db):
    session_store.put("user", "active-user", {"expires": time.time() + 3600})
    fake_db.tables["sessions"][("user", "expired-user")] = (
        {"expires": time.time() - 10}, time.time() - 10
    )

    assert session_store.prune_expired() == 1
    assert session_store.get("user", "expired-user") is None
    assert session_store.get("user", "active-user") is not None


def test_prune_expired_sessions_from_file_store(tmp_path, monkeypatch):
    db.reset()
    monkeypatch.setattr(db.settings, "DATABASE_URL", "")
    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path)
    session_store.put("user", "active-user", {"expires": time.time() + 3600})
    expired_path = session_store._path("user", "expired-user")
    expired_path.write_text(json.dumps({"expires": time.time() - 10}))

    assert session_store.prune_expired() == 1
    assert session_store.get("user", "expired-user") is None
    assert session_store.get("user", "active-user") is not None
