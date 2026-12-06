"""The Postgres rate limiter, driven through a fake connection that applies its upsert."""

from contextlib import contextmanager

from flask import Flask
from types import SimpleNamespace

import pytest
from flask import Flask

from backend.config import settings
from backend.security import rate_limit
from backend.storage import db


class FakeDatabase:
    def __init__(self):
        self.rows = {}
        self.statements = 0

    @contextmanager
    def connection(self, init=None):
        yield self

    @contextmanager
    def cursor(self):
        yield self

    def execute(self, sql, params=()):
        self.statements += 1
        if "INSERT INTO rate_limits" in sql:
            key, window_start, limit = params
            previous = self.rows.get(key)
            if previous is None or window_start > previous[0]:
                self.rows[key] = (window_start, 1)
            elif previous[1] < limit:
                self.rows[key] = (previous[0], previous[1] + 1)
            else:
                self._result = None
                return
            self._result = (self.rows[key][1],)
        elif "SELECT window_start FROM rate_limits" in sql:
            row = self.rows.get(params[0])
            self._result = None if row is None else (row[0],)
        elif "DELETE FROM rate_limits" in sql:
            self.rows = {key: row for key, row in self.rows.items() if row[0] >= params[0]}

    def fetchone(self):
        return self._result


@pytest.fixture
def database(monkeypatch):
    fake = FakeDatabase()
    monkeypatch.setattr(db, "_connection", fake.connection)
    return fake


@pytest.fixture
def clock(monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(rate_limit.time, "time", lambda: now[0])
    return now


def test_workers_share_one_count(database, clock):
    first, second = rate_limit.PostgresRateLimiter(), rate_limit.PostgresRateLimiter()
    assert first.check("scan:198.51.100.1", limit=2, window=60) is None
    assert second.check("scan:198.51.100.1", limit=2, window=60) is None
    assert first.check("scan:198.51.100.1", limit=2, window=60) == pytest.approx(20.0)
    assert second.check("scan:198.51.100.2", limit=2, window=60) is None


def test_a_new_window_starts_a_new_count_and_sweeps_old_rows(database, clock):
    limiter = rate_limit.PostgresRateLimiter()
    limiter.check("scan:198.51.100.1", limit=1, window=60)
    assert limiter.check("scan:198.51.100.1", limit=1, window=60) is not None
    clock[0] += 60
    assert limiter.check("scan:198.51.100.2", limit=1, window=60) is None
    assert "scan:198.51.100.1" not in database.rows
    assert limiter.check("scan:198.51.100.1", limit=1, window=60) is None


def test_an_older_window_does_not_reset_a_newer_count(database, clock):
    limiter = rate_limit.PostgresRateLimiter()
    clock[0] += 60
    assert limiter.check("scan:198.51.100.1", limit=1, window=60) is None
    clock[0] -= 41
    assert rate_limit.PostgresRateLimiter().check("scan:198.51.100.1", limit=1, window=60) == pytest.approx(61.0)
    assert database.rows["scan:198.51.100.1"] == (1_000_020.0, 1)


def test_refused_callers_stop_reaching_the_database(database, clock):
    limiter = rate_limit.PostgresRateLimiter()
    limiter.check("scan:198.51.100.1", limit=1, window=60)
    assert limiter.check("scan:198.51.100.1", limit=1, window=60) is not None
    statements = database.statements
    for _ in range(5):
        assert limiter.check("scan:198.51.100.1", limit=1, window=60) == pytest.approx(20.0)
    assert database.statements == statements
    assert database.rows["scan:198.51.100.1"] == (999_960.0, 1)


def test_the_shared_limiter_is_used_with_postgres(database, clock, monkeypatch):
    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(settings, "PRODUCTION", False)
    monkeypatch.setattr(settings, "RATE_LIMIT_REQUESTS", 1)
    monkeypatch.setattr(settings, "RATE_LIMIT_WINDOW_SECONDS", 60)
    monkeypatch.setattr(rate_limit, "shared_limiter", rate_limit.PostgresRateLimiter())
    assert rate_limit._check("scan:198.51.100.1") is None
    assert rate_limit._check("scan:198.51.100.1") is not None
    assert rate_limit.limiter.tracked_clients() == 0


def test_development_database_outage_uses_local_fallback(monkeypatch, caplog):
    def unreachable(init=None):
        raise OSError("could not connect password=hunter2")
    monkeypatch.setattr(db, "_connection", unreachable)
    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(settings, "PRODUCTION", False)
    monkeypatch.setattr(settings, "RATE_LIMIT_REQUESTS", 1)
    monkeypatch.setattr(settings, "RATE_LIMIT_WINDOW_SECONDS", 60)
    assert rate_limit._check("scan:198.51.100.1") is None
    assert rate_limit._check("scan:198.51.100.1") is not None
    assert "hunter2" not in caplog.text and "OSError" in caplog.text


def test_production_database_outage_fails_closed(monkeypatch, caplog):
    def unreachable(init=None):
        raise OSError("could not connect password=hunter2")
    monkeypatch.setattr(db, "_connection", unreachable)
    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(settings, "PRODUCTION", True)
    with pytest.raises(rate_limit.RateLimitBackendUnavailable):
        rate_limit._check("scan:198.51.100.1")
    assert "hunter2" not in caplog.text
    assert "OSError" in caplog.text


def test_production_without_postgres_fails_closed(monkeypatch):
    monkeypatch.setattr(db, "use_database", lambda: False)
    monkeypatch.setattr(settings, "PRODUCTION", True)
    with pytest.raises(rate_limit.RateLimitBackendUnavailable):
        rate_limit._check("scan:198.51.100.1")


def test_rate_limited_endpoint_returns_503_when_shared_store_is_down(monkeypatch):
    def unavailable(key):
        raise rate_limit.RateLimitBackendUnavailable()
    monkeypatch.setattr(rate_limit, "_check", unavailable)
    app = Flask(__name__)

    @rate_limit.rate_limited
    def protected():
        return {"success": True}

    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "198.51.100.1"}):
        response, status = protected()
    assert status == 503
    assert response.get_json()["reason"] == "rate_limit_unavailable"
    assert response.headers["Retry-After"] == "30"

def test_production_backend_recovers_after_transient_database_outage(database, monkeypatch):
    monkeypatch.setattr(settings, "PRODUCTION", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_REQUESTS", 1)
    monkeypatch.setattr(settings, "RATE_LIMIT_WINDOW_SECONDS", 60)
    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(rate_limit, "shared_limiter", rate_limit.PostgresRateLimiter())

    def unreachable(init=None):
        raise OSError("temporary database outage")

    monkeypatch.setattr(db, "_connection", unreachable)
    with pytest.raises(rate_limit.RateLimitBackendUnavailable):
        rate_limit._check("scan:198.51.100.9")

    # Restore the shared store without restarting the application process.
    monkeypatch.setattr(db, "_connection", database.connection)
    assert rate_limit._check("scan:198.51.100.9") is None
    assert isinstance(rate_limit._check("scan:198.51.100.9"), float)



def test_rate_limit_keys_are_scoped_to_authenticated_user_and_repository(monkeypatch):
    from backend.security import github_auth, rate_limit

    monkeypatch.setattr(
        github_auth,
        "current_user",
        lambda: SimpleNamespace(login="Anele"),
    )
    keys = []
    monkeypatch.setattr(rate_limit, "_check", lambda key: keys.append(key) or None)

    app = Flask(__name__)

    @rate_limit.rate_limited
    def scan_repository(owner, name):
        return {"success": True}

    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "192.0.2.10"}):
        assert scan_repository(owner="Octo", name="Demo") == {"success": True}

    assert keys == [
        "scan_repository:user:anele",
        "scan_repository:user:anele:repo:octo/demo",
    ]


def test_rate_limit_falls_back_to_client_ip_without_authenticated_user(monkeypatch):
    from backend.security import github_auth, rate_limit

    monkeypatch.setattr(github_auth, "current_user", lambda: None)
    keys = []
    monkeypatch.setattr(rate_limit, "_check", lambda key: keys.append(key) or None)

    app = Flask(__name__)

    @rate_limit.rate_limited
    def webhook():
        return {"success": True}

    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "192.0.2.25"}):
        assert webhook() == {"success": True}

    assert keys == ["webhook:ip:192.0.2.25"]


def test_rate_limit_returns_429_when_repository_budget_is_exhausted(monkeypatch):
    from backend.security import github_auth, rate_limit

    monkeypatch.setattr(
        github_auth,
        "current_user",
        lambda: SimpleNamespace(login="Anele"),
    )
    monkeypatch.setattr(
        rate_limit,
        "_check",
        lambda key: 12 if ":repo:" in key else None,
    )

    app = Flask(__name__)

    @rate_limit.rate_limited
    def scan_repository(owner, name):
        return {"success": True}

    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "192.0.2.10"}):
        response, status = scan_repository(owner="Octo", name="Demo")

    assert status == 429
    assert response.get_json()["error"] == "Too many requests. Please retry shortly."
    assert response.headers["Retry-After"] == "12"


def test_outbound_side_effect_routes_have_rate_limit_wrappers():
    from backend.app import app

    endpoints = (
        "register_repository_application",
        "refresh_repositories",
        "trigger_repository_scan",
        "sync_all_tickets",
        "open_finding_ticket",
        "sync_application_tickets",
        "test_alert",
        "send_digest",
    )
    for endpoint in endpoints:
        assert hasattr(app.view_functions[endpoint], "__wrapped__"), endpoint
