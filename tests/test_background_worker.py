"""Tests for the durable background worker lifecycle and handler registry."""

import threading

import pytest

from backend.jobs import worker


def _job(kind="ticket_sync"):
    return {
        "id": "job-123",
        "kind": kind,
        "payload": {"application_id": "app-123", "origin_request_id": "request-456"},
    }


def test_execute_job_persists_success_and_correlated_lifecycle(monkeypatch):
    events = []
    finished = []
    monkeypatch.setitem(worker.JOB_HANDLERS, "test_handler", lambda job: {"errors": 0, "synced": 2})
    monkeypatch.setattr(worker.jobs, "finish", lambda *args: finished.append(args) or {"state": "completed"})
    monkeypatch.setattr(worker.jobs, "fail", lambda *args, **kwargs: pytest.fail("successful job must not fail"))
    monkeypatch.setattr(worker.observability, "record_background_job_event", lambda *args, **kwargs: events.append((args, kwargs)))

    worker.execute_job(_job("test_handler"), "worker-1", heartbeat_seconds=30)

    assert finished[0][0:3] == ("job-123", "worker-1", "completed")
    assert [item[0][1] for item in events] == ["started", "completed"]
    assert all(item[1]["job_id"] == "job-123" for item in events)
    assert all(item[1]["origin_request_id"] == "request-456" for item in events)


def test_execute_job_marks_permanent_errors_non_retryable(monkeypatch):
    failures = []
    monkeypatch.setitem(worker.JOB_HANDLERS, "test_handler", lambda _job: (_ for _ in ()).throw(worker.PermanentJobError("bad input")))
    monkeypatch.setattr(worker.jobs, "fail", lambda *args, **kwargs: failures.append((args, kwargs)) or {"state": "failed"})
    monkeypatch.setattr(worker.observability, "record_background_job_event", lambda *args, **kwargs: None)

    worker.execute_job(_job("test_handler"), "worker-1", heartbeat_seconds=30)

    assert failures[0][0][0:3] == ("job-123", "worker-1", "PermanentJobError")
    assert failures[0][1]["retryable"] is False


def test_ticket_sync_handler_loads_persisted_application_and_findings(monkeypatch):
    observed = []
    monkeypatch.setattr(worker, "active", lambda: object())
    monkeypatch.setattr(worker.scans, "load_application", lambda identifier: {"id": identifier})
    monkeypatch.setattr(worker.finding_store, "load_findings", lambda identifier: [{"id": identifier}])
    monkeypatch.setattr(worker, "sync_application", lambda application, findings: observed.append((application, findings)) or {"synced": 1, "errors": 0})

    result = worker._ticket_sync_handler(_job())

    assert result == {"synced": 1, "errors": 0}
    assert observed == [({"id": "app-123"}, [{"id": "app-123"}])]


def test_worker_refuses_to_start_without_postgres(monkeypatch):
    monkeypatch.setattr(worker.db, "use_database", lambda: False)
    with pytest.raises(RuntimeError, match="requires PostgreSQL"):
        worker.run(stop_event=threading.Event())


def test_worker_validates_concurrency_and_lease_configuration(monkeypatch):
    monkeypatch.setattr(worker.db, "use_database", lambda: True)
    with pytest.raises(ValueError, match="concurrency"):
        worker.run(config=worker.WorkerConfig(concurrency=0))
    with pytest.raises(ValueError, match="heartbeat_seconds"):
        worker.run(config=worker.WorkerConfig(heartbeat_seconds=90, lease_seconds=120))
