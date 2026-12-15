"""URL discovery handler tests for the durable worker."""

import json

import pytest

from backend import app as app_module
from backend.jobs import worker


def _job(url="https://example.test"):
    return {
        "id": "job-12345678",
        "kind": "url_discovery",
        "payload": {"url": url, "origin_request_id": "request-123"},
    }


def _response(status=200, payload=None, outcome="completed"):
    response = app_module.app.response_class(
        json.dumps(payload or {"success": True, "application_id": "application-1"}),
        status=status,
        mimetype="application/json",
    )
    response.headers["X-SecGuard-Scan-Outcome"] = outcome
    return response


def _mock_discovery(monkeypatch, status=200, payload=None, outcome="completed"):
    monkeypatch.setattr("backend.route_jobs._scan_url", lambda value: value)
    monkeypatch.setattr(
        "backend.route_discovery._discover_application",
        lambda url, compatibility: _response(status, payload, outcome),
    )


def test_url_discovery_handler_returns_partial_outcome(monkeypatch):
    _mock_discovery(monkeypatch, outcome="partial")

    result = worker._url_discovery_handler(_job())

    assert result == {
        "application_id": "application-1",
        "scan_status": "partial",
        "errors": 1,
    }


def test_url_discovery_handler_marks_completed_scan(monkeypatch):
    _mock_discovery(monkeypatch)

    result = worker._url_discovery_handler(_job())

    assert result["application_id"] == "application-1"
    assert result["scan_status"] == "completed"
    assert result["errors"] == 0


def test_url_discovery_handler_retries_transient_http_failure(monkeypatch):
    _mock_discovery(monkeypatch, status=503, payload={"error": "unavailable"})

    with pytest.raises(RuntimeError, match="url_discovery_transient_error"):
        worker._url_discovery_handler(_job())


def test_url_discovery_handler_does_not_retry_rejected_target(monkeypatch):
    _mock_discovery(monkeypatch, status=403, payload={"error": "blocked"})

    with pytest.raises(worker.PermanentJobError, match="url_discovery_rejected"):
        worker._url_discovery_handler(_job())


def test_url_discovery_handler_requires_persisted_application_reference(monkeypatch):
    _mock_discovery(monkeypatch, payload={"success": True})

    with pytest.raises(RuntimeError, match="url_discovery_result_missing_application"):
        worker._url_discovery_handler(_job())


def test_worker_dispatch_persists_partial_url_scan_before_terminal_state(monkeypatch):
    from backend.storage import jobs

    _mock_discovery(monkeypatch, outcome="partial")
    monkeypatch.setattr(jobs, "heartbeat", lambda *args, **kwargs: {"state": "running"})
    finished = {}
    monkeypatch.setattr(
        jobs,
        "finish",
        lambda job_id, worker_id, state, result: finished.update(
            {"job_id": job_id, "state": state, "result": result}
        ) or {"state": state},
    )
    monkeypatch.setattr(
        worker.observability,
        "record_background_job_event",
        lambda *args, **kwargs: None,
    )

    worker.execute_job(_job(), "worker-test", heartbeat_seconds=1)

    assert finished["job_id"] == "job-12345678"
    assert finished["state"] == "partial"
    assert finished["result"]["application_id"] == "application-1"
    assert finished["result"]["scan_status"] == "partial"
