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
    targets = []
    yield targets
    with db._connection(init=jobs._init_schema) as connection, connection.cursor() as cursor:
        for target in targets:
            cursor.execute("DELETE FROM scan_jobs WHERE target_key = %s", (target,))
    db.reset()


def _unique() -> str:
    return uuid.uuid4().hex


def _track(postgres_queue: list[str], target: str) -> str:
    postgres_queue.append(target)
    return target


def _age_jobs(identifiers: list[str]) -> None:
    with db._connection(init=jobs._init_schema) as connection, connection.cursor() as cursor:
        for index, identifier in enumerate(identifiers):
            cursor.execute(
                "UPDATE scan_jobs SET created_at = NOW() - (%s * INTERVAL '1 second') WHERE id = %s",
                (len(identifiers) - index, identifier),
            )


def _make_available(identifier: str) -> None:
    with db._connection(init=jobs._init_schema) as connection, connection.cursor() as cursor:
        cursor.execute(
            "UPDATE scan_jobs SET available_at = NOW() - INTERVAL '1 second' WHERE id = %s",
            (identifier,),
        )


def test_postgres_job_enqueue_is_idempotent_and_claim_is_fair(postgres_queue):
    suffix = _unique()
    target_a = _track(postgres_queue, f"queue-test-a-{suffix}")
    target_b = _track(postgres_queue, f"queue-test-b-{suffix}")
    first = jobs.enqueue("scan-test", target_a, f"idem-a-{suffix}", {"application_id": "app-a"}, max_attempts=2)
    duplicate = jobs.enqueue("scan-test", target_a, f"idem-a-{suffix}", {"application_id": "ignored"})
    second = jobs.enqueue("scan-test", target_a, f"idem-b-{suffix}", {"application_id": "app-a"}, max_attempts=2)
    other_target = jobs.enqueue("scan-test", target_b, f"idem-c-{suffix}", {"application_id": "app-b"})

    assert duplicate["id"] == first["id"]
    assert duplicate["payload"] == {"application_id": "app-a"}
    _age_jobs([first["id"], second["id"], other_target["id"]])
    assert jobs.claim(f"worker-{suffix}", global_limit=3, per_target_limit=1)["id"] == first["id"]
    assert jobs.claim(f"worker-{suffix}-2", global_limit=3, per_target_limit=1)["id"] == other_target["id"]
    assert jobs.claim(f"worker-{suffix}-3", global_limit=3, per_target_limit=1) is None


def test_postgres_job_heartbeat_and_cooperative_cancellation(postgres_queue):
    suffix = _unique()
    target = _track(postgres_queue, f"heartbeat-{suffix}")
    job = jobs.enqueue("scan-test", target, f"idem-{suffix}", {"application_id": "app-a"})
    claimed = jobs.claim(f"worker-{suffix}")
    assert claimed["id"] == job["id"]

    heartbeat = jobs.heartbeat(job["id"], f"worker-{suffix}", progress={"stage": "analysis", "completed": 2, "total": 5})
    assert heartbeat["progress"]["completed"] == 2
    assert jobs.cancel(job["id"])["state"] == "cancel_requested"
    assert jobs.finish(job["id"], f"worker-{suffix}", "completed", {"result_ref": "result-a"})["state"] == "cancelled"


def test_postgres_job_retry_exhaustion_is_bounded(postgres_queue):
    suffix = _unique()
    target = _track(postgres_queue, f"retry-{suffix}")
    job = jobs.enqueue("scan-test", target, f"idem-{suffix}", {"application_id": "app-a"}, max_attempts=2)

    first_claim = jobs.claim(f"worker-{suffix}")
    first_failure = jobs.fail(job["id"], f"worker-{suffix}", "temporary_provider_error", backoff_seconds=1)
    assert first_claim["id"] == job["id"]
    assert first_failure["state"] == "retry_wait"
    _make_available(job["id"])
    second_claim = jobs.claim(f"retry-worker-{suffix}")
    terminal = jobs.fail(job["id"], f"retry-worker-{suffix}", "temporary_provider_error", backoff_seconds=1)
    assert second_claim["id"] == job["id"]
    assert terminal["state"] == "failed"
    assert terminal["attempts"] == 2


def test_postgres_expired_lease_is_recovered_and_audited(postgres_queue):
    suffix = _unique()
    target = _track(postgres_queue, f"recovery-{suffix}")
    job = jobs.enqueue("scan-test", target, f"idem-{suffix}", {"application_id": "app-c"}, max_attempts=2)
    claimed = jobs.claim(f"recovery-worker-{suffix}")
    assert claimed["id"] == job["id"]
    with db._connection(init=jobs._init_schema) as connection, connection.cursor() as cursor:
        cursor.execute("UPDATE scan_jobs SET lease_until = NOW() - INTERVAL '1 second' WHERE id = %s", (job["id"],))

    assert jobs.recover_expired() == 1
    assert jobs.get(job["id"])["state"] == "retry_wait"
    assert jobs.get(job["id"], include_events=True)["events"]


def test_postgres_concurrent_workers_respect_global_and_target_limits(postgres_queue):
    from concurrent.futures import ThreadPoolExecutor

    suffix = _unique()
    targets = [_track(postgres_queue, f"concurrent-{index}-{suffix}") for index in range(8)]
    jobs_created = [
        jobs.enqueue("scan-test", target, f"concurrent-idem-{index}-{suffix}", {"application_id": f"app-{index}"})
        for index, target in enumerate(targets)
    ]
    _age_jobs([item["id"] for item in jobs_created])

    def claim(index: int):
        return jobs.claim(f"parallel-worker-{index}-{suffix}", global_limit=4, per_target_limit=1)

    with ThreadPoolExecutor(max_workers=8) as executor:
        claimed = list(executor.map(claim, range(8)))

    claimed_ids = [item["id"] for item in claimed if item is not None]
    assert len(claimed_ids) == 4
    assert len(set(claimed_ids)) == 4
    assert set(claimed_ids).issubset({item["id"] for item in jobs_created})
    assert jobs.claim(f"parallel-worker-overflow-{suffix}", global_limit=4, per_target_limit=1) is None


def test_postgres_concurrent_workers_respect_global_and_target_limits(postgres_queue):
    from concurrent.futures import ThreadPoolExecutor

    suffix = _unique()
    targets = [_track(postgres_queue, f"concurrent-{index}-{suffix}") for index in range(8)]
    jobs_created = [
        jobs.enqueue("scan-test", target, f"concurrent-idem-{index}-{suffix}", {"application_id": f"app-{index}"})
        for index, target in enumerate(targets)
    ]
    _age_jobs([item["id"] for item in jobs_created])

    def claim(index: int):
        return jobs.claim(f"parallel-worker-{index}-{suffix}", global_limit=4, per_target_limit=1)

    with ThreadPoolExecutor(max_workers=8) as executor:
        claimed = list(executor.map(claim, range(8)))

    claimed_ids = [item["id"] for item in claimed if item is not None]
    assert len(claimed_ids) == 4
    assert len(set(claimed_ids)) == 4
    assert set(claimed_ids).issubset({item["id"] for item in jobs_created})
    assert jobs.claim(f"parallel-worker-overflow-{suffix}", global_limit=4, per_target_limit=1) is None
