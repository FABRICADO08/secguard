from __future__ import annotations

import json
import hashlib


from backend.config import settings
from backend.storage import jobs


def _job(**overrides):
    value = {
        "id": "job-12345678",
        "kind": "url_discovery",
        "target_key": hashlib.sha256(b"https://example.test").hexdigest(),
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


def _mock_enqueue_capture(monkeypatch):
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
    return captured


def _assert_safe_enqueue_metadata(response, captured):
    assert response.status_code == 202
    assert response.headers["Location"] == "/api/jobs/job-12345678"
    assert captured["kind"] == "url_discovery"
    assert captured["idempotency_key"] == hashlib.sha256(b"scan-request-123").hexdigest()
    assert captured["idempotency_key"] != "scan-request-123"
    assert captured["target_key"] == hashlib.sha256(b"https://example.test/path").hexdigest()
    assert captured["payload"]["url"] == "https://example.test/path"


def _assert_enqueue_response_redacts_private_fields(response):
    body = response.get_json()["job"]
    assert body["status"] == "queued"
    assert "payload" not in body
    assert "target_key" not in body
    assert "idempotency_key" not in body


def _assert_safe_enqueue_response(response, captured):
    _assert_safe_enqueue_metadata(response, captured)
    _assert_enqueue_response_redacts_private_fields(response)


def test_enqueue_url_scan_requires_idempotency_and_returns_safe_job(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    monkeypatch.setattr("backend.route_jobs.assert_target_allowed", lambda url: None)
    captured = _mock_enqueue_capture(monkeypatch)
    response = client.post(
        "/api/jobs/url-scan",
        json={"url": "https://example.test/path"},
        headers={
            "Authorization": "Bearer test-master-token",
            "Idempotency-Key": "scan-request-123",
        },
    )
    _assert_safe_enqueue_response(response, captured)


def test_enqueue_rejects_credential_query_parameters(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    monkeypatch.setattr(
        "backend.route_jobs.jobs.enqueue",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not enqueue")),
    )

    response = client.post(
        "/api/jobs/url-scan",
        json={"url": "https://example.test/path?auth_token=secret"},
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


def test_enqueue_requires_idempotency_key(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    monkeypatch.setattr("backend.route_jobs.assert_target_allowed", lambda url: None)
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


def test_idempotency_key_cannot_be_reused_for_a_different_target(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "test-master-token")
    monkeypatch.setattr("backend.route_jobs.assert_target_allowed", lambda url: None)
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
