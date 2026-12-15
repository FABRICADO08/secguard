"""Validation and safe decoding for the durable PostgreSQL job queue."""

import pytest

from backend.storage import jobs


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("", "app-1", "key", {}), "kind"),
        (("scan", "", "key", {}), "target_key"),
        (("scan", "app-1", "", {}), "idempotency_key"),
        (("scan", "app-1", "key", []), "payload"),
        (("scan", "app-1", "key", {}, 0), "max_attempts"),
        (("scan", "app-1", "key", {}, 11), "max_attempts"),
    ],
)
def test_enqueue_rejects_invalid_input_before_database_access(monkeypatch, args, message):
    monkeypatch.setattr(jobs.db, "_connection", lambda **kwargs: pytest.fail("database must not be touched"))
    with pytest.raises(ValueError, match=message):
        jobs.enqueue(*args)


def test_enqueue_rejects_oversized_payload_before_database_access(monkeypatch):
    monkeypatch.setattr(jobs.db, "_connection", lambda **kwargs: pytest.fail("database must not be touched"))
    with pytest.raises(ValueError, match="64 KiB"):
        jobs.enqueue("scan", "app-1", "key", {"reference": "x" * (65 * 1024)})


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (lambda: jobs.claim("", 120, 4, 1), "worker_id"),
        (lambda: jobs.claim("worker", 1, 4, 1), "lease_seconds"),
        (lambda: jobs.claim("worker", 120, 0, 1), "global_limit"),
        (lambda: jobs.claim("worker", 120, 2, 3), "per_target_limit"),
        (lambda: jobs.heartbeat("job", "", lease_seconds=120), "worker_id"),
        (lambda: jobs.heartbeat("job", "worker", lease_seconds=1), "lease_seconds"),
        (lambda: jobs.heartbeat("job", "worker", progress=[]), "progress"),
        (lambda: jobs.heartbeat("job", "worker", progress={"secret": "not allowed"}), "progress"),
        (lambda: jobs.heartbeat("job", "worker", progress={"stage": "unsafe/token"}), "stage"),
        (lambda: jobs.finish("job", "", "completed"), "worker_id"),
        (lambda: jobs.finish("job", "worker", "running"), "terminal"),
        (lambda: jobs.finish("job", "worker", "completed", []), "result"),
        (lambda: jobs.fail("job", "", "error"), "worker_id"),
        (lambda: jobs.fail("job", "worker", "error", backoff_seconds=0), "backoff_seconds"),
        (lambda: jobs.recover_expired(0), "limit"),
    ],
)
def test_worker_operations_validate_arguments_before_database_access(monkeypatch, call, message):
    monkeypatch.setattr(jobs.db, "_connection", lambda **kwargs: pytest.fail("database must not be touched"))
    with pytest.raises(ValueError, match=message):
        call()


def test_decode_accepts_driver_json_objects_and_json_text():
    values = ("job-1", "scan", "app-1", "key", {"url": "https://example.test"}, "queued",
              0, 3, None, None, None, None, {}, None, None, None, None, None, None)
    decoded = jobs._decode(values)
    assert decoded["payload"] == {"url": "https://example.test"}
    assert decoded["progress"] == {}

    text_values = list(values)
    text_values[4] = '{"url":"https://example.test"}'
    assert jobs._decode(tuple(text_values))["payload"] == {"url": "https://example.test"}


def test_decode_missing_row():
    assert jobs._decode(None) is None
