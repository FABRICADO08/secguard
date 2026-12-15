"""PostgreSQL integration tests for durable job claims and lifecycle recovery."""

from __future__ import annotations

import os
import uuid

import pytest

from backend.storage import db, jobs


@pytest.fixture
def postgres_queue(monkeypatch):
    url = os.environ.get("SECGUARD_TEST_POSTGRES_URL", "").strip()
    if not url:
        pytest.skip("SECGUARD_TEST_POSTGRES_URL is not configured")
    import pg8000

    monkeypatch.setattr(db, "_override", True)
    monkeypatch.setattr(db, "_connector", lambda: pg8000.connect(**db._connection_kwargs(url)))
    monkeypatch.setattr(db, "_ready", set())
    yield
    db.reset()


def _unique() -> str:
    return uuid.uuid4().hex


def test_postgres_job_lifecycle_idempotency_fair_claim_and_retry(postgres_queue):
    suffix = _unique()
    target_a = f"queue-test-a-{suffix}"
    target_b = f"queue-test-b-{suffix}"
    first = jobs.enqueue("scan-test", target_a, f"idem-a-{suffix}", {"application_id": "app-a"}, max_attempts=2)
    duplicate = jobs.enqueue("scan-test", target_a, f"idem-a-{suffix}", {"application_id": "ignored"})
    second = jobs.enqueue("scan-test", target_a, f"idem-b-{suffix}", {"application_id": "app-a"}, max_attempts=2)
    other_target = jobs.enqueue("scan-test", target_b, f"idem-c-{suffix}", {"application_id": "app-b"})

    assert duplicate["id"] == first["id"]
    assert duplicate["payload"] == {"application_id": "app-a"}
    with db._connection(init=jobs._init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("UPDATE scan_jobs SET created_at = NOW() - INTERVAL '3 seconds' WHERE id = %s", (first["id"],))
        cursor.execute("UPDATE scan_jobs SET created_at = NOW() - INTERVAL '2 seconds' WHERE id = %s", (second["id"],))
        cursor.execute("UPDATE scan_jobs SET created_at = NOW() - INTERVAL '1 second' WHERE id = %s", (other_target["id"],))

    claimed = jobs.claim(f"worker-{suffix}", global_limit=3, per_target_limit=1)
    assert claimed["id"] == first["id"]
    assert jobs.claim(f"worker-{suffix}-2", global_limit=3, per_target_limit=1)["id"] == other_target["id"]
    assert jobs.claim(f"worker-{suffix}-3", global_limit=3, per_target_limit=1) is None

    heartbeat = jobs.heartbeat(first["id"], f"worker-{suffix}", progress={"stage": "analysis", "completed": 2, "total": 5})
    assert heartbeat["progress"]["completed"] == 2
    requested = jobs.cancel(first["id"])
    assert requested["state"] == "cancel_requested"
    terminal = jobs.finish(first["id"], f"worker-{suffix}", "completed", {"result_ref": "result-a"})
    assert terminal["state"] == "cancelled"

    second_claim = jobs.claim(f"retry-worker-{suffix}", global_limit=4, per_target_limit=2)
    assert second_claim["id"] == second["id"]
    retry = jobs.fail(second["id"], f"retry-worker-{suffix}", "temporary_provider_error", retryable=True, backoff_seconds=1)
    assert retry["state"] == "retry_wait"
    with db._connection(init=jobs._init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("UPDATE scan_jobs SET available_at = NOW() - INTERVAL '1 second' WHERE id = %s", (second["id"],))
    second_retry = jobs.claim(f"retry-worker-{suffix}-2", global_limit=4, per_target_limit=2)
    assert second_retry["id"] == second["id"]
    failed = jobs.fail(second["id"], f"retry-worker-{suffix}-2", "temporary_provider_error", retryable=True, backoff_seconds=1)
    assert failed["state"] == "failed"
    assert failed["attempts"] == 2

    recovered = jobs.enqueue("scan-test", f"recovery-{suffix}", f"idem-recovery-{suffix}", {"application_id": "app-c"}, max_attempts=2)
    recovery_claim = jobs.claim(f"recovery-worker-{suffix}")
    assert recovery_claim["id"] == recovered["id"]
    with db._connection(init=jobs._init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("UPDATE scan_jobs SET lease_until = NOW() - INTERVAL '1 second' WHERE id = %s", (recovered["id"],))
    assert jobs.recover_expired() == 1
    assert jobs.get(recovered["id"])["state"] == "retry_wait"
    assert jobs.get(recovered["id"], include_events=True)["events"]
    with db._connection(init=jobs._init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("DELETE FROM scan_jobs WHERE target_key IN (%s, %s, %s)", (target_a, target_b, f"recovery-{suffix}"))
