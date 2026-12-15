from __future__ import annotations

import hashlib
import json

from flask import Flask

from backend.config import settings
from backend.jobs import worker


def _job(**overrides):
    value = {
        "id": "job-12345678",
        "kind": "url_discovery",
        "target_key": hashlib.sha256(b"example.test").hexdigest(),
        "state": "queued",
        "attempts": 0,
        "max_attempts": 3,
        "payload": {"url": "https://example.test", "origin_request_id": "request-123"},
        "progress": {},
        "result": None,
        "error_code": None,
        "created_at": "2026-12-15T10:00:00Z",
        "started_at": None,
        "finished_at": None,
        "updated_at": "2026-12-15T10:00:00Z",
    }
    value.update(overrides)
    return value


def test_enqueue_url_scan_requires_idempotency_and_returns_safe_job(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    captured = {}

    def enqueue(kind, target_key, idempotency_key, payload):
        captured.update({
            "kind": kind,
            "target_key": target_key,
            "idempotency_key": idempotency_key,
            "payload": payload,
        })
        return _job(target_key=target_key)

    monkeypatch.setattr("backend.route_jobs.jobs.enqueue", enqueue)
    response = client.post(
        "/api/jobs/url-scan",
        json={"url": "https://example.test/path"},
        headers={
            "Authorization": "Bearer test-master-token",
            "Idempotency-Key": "scan-request-123",
        },
    )

    assert response.status_code == 202
    assert response.headers["Location"] == "/api/jobs/job-12345678"
    assert captured["kind"] == "url_discovery"
    assert captured["idempotency_key"] == "scan-request-123"
    assert captured["target_key"] != "https://example.test/path"
    assert captured["payload"]["url"] == "https://example.test/path"
    body = response.get_json()["job"]
    assert body["status"] == "queued"
    assert "payload" not in body
    assert "target_key" not in body
    assert "idempotency_key" not in body


def test_enqueue_rejects_credential_query_parameters(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    monkeypatch.setattr(
        "backend.route_jobs.jobs.enqueue",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not enqueue")),
    )

    response = client.post(
        "/api/jobs/url-scan",
        json={"url": "https://example.test/path?access_token=secret"},
        headers={
            "Authorization": "Bearer test-master-token",
            "Idempotency-Key": "scan-request-124",
        },
    )

    assert response.status_code == 400
    assert "credential-like query parameters" in response.get_json()["error"]


def test_job_status_redacts_payload_target_and_unapproved_event_metadata(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    record = _job(
        target_key="sha256-private-target",
        idempotency_key="private-idempotency-key",
        lease_owner="worker-secret",
        payload={"url": "https://example.test", "access_token": "never-return"},
        events=[{
            "event": "started",
            "created_at": "2026-12-15T10:00:01Z",
            "metadata": {"worker_id": "worker-1", "private_value": "not-returned"},
        }],
    )
    monkeypatch.setattr("backend.route_jobs.jobs.get", lambda *args, **kwargs: record)

    response = client.get(
        "/api/jobs/job-12345678",
        headers={"Authorization": "Bearer test-master-token"},
    )

    assert response.status_code == 200
    job = response.get_json()["job"]
    serialized = json.dumps(job)
    for private in ("sha256-private-target", "private-idempotency-key", "worker-secret", "never-return", "not-returned"):
        assert private not in serialized
    assert job["events"][0]["metadata"] == {"worker_id": "worker-1"}


def test_worker_persists_partial_discovery_result_and_correlates_lifecycle(monkeypatch):
    app = Flask("worker-test")
    claimed = _job(state="running")
    finished = {}
    telemetry = []

    monkeypatch.setattr(worker.jobs, "claim", lambda *args, **kwargs: claimed)
    monkeypatch.setattr(worker.jobs, "heartbeat", lambda *args, **kwargs: claimed)
    monkeypatch.setattr(worker, "assert_target_allowed", lambda url: None)

    def discover(url, compatibility):
        assert url == "https://example.test"
        response = app.response_class(
            json.dumps({"success": True, "application_id": "application-1"}),
            status=200,
            mimetype="application/json",
        )
        response.headers["X-SecGuard-Scan-Outcome"] = "partial"
        return response

    monkeypatch.setattr("backend.route_discovery._discover_application", discover)

    def finish(job_id, worker_id, state, result):
        finished.update({"job_id": job_id, "worker_id": worker_id, "state": state, "result": result})
        return {"state": state}

    monkeypatch.setattr(worker.jobs, "finish", finish)
    monkeypatch.setattr(
        worker.observability,
        "record_background_job_event",
        lambda *args, **kwargs: telemetry.append((args, kwargs)),
    )

    assert worker.run_once(app, object(), "worker-1") is True
    assert finished["state"] == "partial"
    assert finished["result"] == {
        "application_id": "application-1",
        "scan_status": "partial",
    }
    assert [item[0][1] for item in telemetry] == ["started", "partial"]
    assert telemetry[0][1]["job_id"] == "job-12345678"
    assert telemetry[0][1]["origin_request_id"] == "request-123"


def test_worker_does_not_retry_invalid_queued_target(monkeypatch):
    app = Flask("worker-invalid-test")
    claimed = _job(payload={"url": "file:///etc/passwd"})
    failure = {}

    monkeypatch.setattr(worker.jobs, "claim", lambda *args, **kwargs: claimed)
    monkeypatch.setattr(worker.jobs, "heartbeat", lambda *args, **kwargs: claimed)

    def fail(job_id, worker_id, error_code, retryable=True, **kwargs):
        failure.update({"error_code": error_code, "retryable": retryable})
        return {"state": "failed"}

    monkeypatch.setattr(worker.jobs, "fail", fail)
    monkeypatch.setattr(
        worker.observability, "record_background_job_event", lambda *args, **kwargs: None
    )

    assert worker.run_once(app, object(), "worker-1") is True
    assert failure == {"error_code": "invalid_job_target", "retryable": False}


def test_enqueue_requires_idempotency_key(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    monkeypatch.setattr(
        "backend.route_jobs.jobs.enqueue",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not enqueue")),
    )

    response = client.post(
        "/api/jobs/url-scan",
        json={"url": "https://example.test"},
        headers={"Authorization": "Bearer test-master-token"},
    )

    assert response.status_code == 400
    assert "Idempotency-Key" in response.get_json()["error"]


def test_enqueue_rejects_url_fragments(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    monkeypatch.setattr(
        "backend.route_jobs.jobs.enqueue",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not enqueue")),
    )

    response = client.post(
        "/api/jobs/url-scan",
        json={"url": "https://example.test/#session-secret"},
        headers={
            "Authorization": "Bearer test-master-token",
            "Idempotency-Key": "scan-request-125",
        },
    )

    assert response.status_code == 400
    assert "fragments" in response.get_json()["error"]


def test_cancel_job_returns_filtered_lifecycle(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    record = _job(state="cancelled", events=[{
        "event": "cancelled",
        "created_at": "2026-12-15T10:00:02Z",
        "metadata": {"worker_id": "worker-1", "raw_payload": "must-not-return"},
    }])
    monkeypatch.setattr("backend.route_jobs.jobs.cancel", lambda job_id: record)
    monkeypatch.setattr("backend.route_jobs.jobs.get", lambda *args, **kwargs: record)

    response = client.post(
        "/api/jobs/job-12345678/cancel",
        headers={"Authorization": "Bearer test-master-token"},
    )

    assert response.status_code == 200
    job = response.get_json()["job"]
    assert job["status"] == "cancelled"
    assert job["events"][0]["metadata"] == {"worker_id": "worker-1"}


def test_worker_retries_transient_discovery_failure(monkeypatch):
    app = Flask("worker-retry-test")
    claimed = _job(state="running")
    failure = {}
    monkeypatch.setattr(worker.jobs, "claim", lambda *args, **kwargs: claimed)
    monkeypatch.setattr(worker.jobs, "heartbeat", lambda *args, **kwargs: claimed)
    monkeypatch.setattr(worker, "assert_target_allowed", lambda url: None)

    def discover(url, compatibility):
        response = app.response_class(
            json.dumps({"success": False, "reason": "unreachable"}),
            status=502,
            mimetype="application/json",
        )
        return response

    monkeypatch.setattr("backend.route_discovery._discover_application", discover)

    def fail(job_id, worker_id, error_code, retryable=True, **kwargs):
        failure.update({"error_code": error_code, "retryable": retryable})
        return {"state": "retry_wait"}

    monkeypatch.setattr(worker.jobs, "fail", fail)
    telemetry = []
    monkeypatch.setattr(
        worker.observability,
        "record_background_job_event",
        lambda *args, **kwargs: telemetry.append(args),
    )

    assert worker.run_once(app, object(), "worker-1") is True
    assert failure == {"error_code": "url_discovery_transient_error", "retryable": True}
    assert telemetry[-1][1] == "retried"


def test_idempotency_key_cannot_be_reused_for_a_different_target(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    monkeypatch.setattr("backend.route_jobs.jobs.enqueue", lambda *args, **kwargs: _job(target_key="another-target"))
    response = client.post("/api/jobs/url-scan", json={"url": "https://example.test/other-path"}, headers={"Authorization": "Bearer test-master-token", "Idempotency-Key": "scan-request-125"})
    assert response.status_code == 409
    assert response.get_json()["code"] == "idempotency_key_conflict"


def test_missing_job_status_returns_404_not_queue_unavailable(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    monkeypatch.setattr("backend.route_jobs.jobs.get", lambda *args, **kwargs: (_ for _ in ()).throw(jobs.JobNotFound("missing")))
    response = client.get("/api/jobs/missing", headers={"Authorization": "Bearer test-master-token"})
    assert response.status_code == 404


def test_cancel_job_returns_public_status_without_private_payload(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    record = _job(state="cancel_requested", payload={"url": "https://example.test", "secret": "private"})
    monkeypatch.setattr("backend.route_jobs.jobs.cancel", lambda _job_id: record)
    monkeypatch.setattr("backend.route_jobs.jobs.get", lambda *args, **kwargs: record)
    response = client.post("/api/jobs/job-12345678/cancel", headers={"Authorization": "Bearer test-master-token"})
    assert response.status_code == 200
    assert response.get_json()["job"]["status"] == "cancel_requested"
    assert "private" not in response.get_data(as_text=True)
