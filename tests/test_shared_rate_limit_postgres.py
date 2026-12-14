"""Real Postgres integration tests for cross-worker rate-limit atomicity.

CI supplies SECGUARD_TEST_POSTGRES_URL using an ephemeral Postgres service.
Local runs skip these tests unless that variable is configured.
"""
from concurrent.futures import ThreadPoolExecutor
import os
import uuid

import pytest

from backend.security.rate_limit import PostgresRateLimiter
from backend.storage import db


@pytest.fixture
def postgres_rate_limit_table(monkeypatch):
    url = os.environ.get("SECGUARD_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("SECGUARD_TEST_POSTGRES_URL is not configured")

    pg8000 = pytest.importorskip("pg8000")
    monkeypatch.setattr(
        db,
        "_connector",
        lambda: pg8000.connect(**db._connection_kwargs(url)),
    )
    db._ready.discard(__import__("backend.security.rate_limit", fromlist=["_init_schema"])._init_schema)
    key_prefix = f"test:{uuid.uuid4().hex}:"
    yield key_prefix
    with db._connection() as connection, connection.cursor() as cursor:
        cursor.execute("DELETE FROM rate_limits WHERE key LIKE %s", (key_prefix + "%",))


def test_independent_worker_limiters_share_atomic_budget(postgres_rate_limit_table):
    """Only the configured number of concurrent calls may consume the budget."""
    prefix = postgres_rate_limit_table
    limit = 17
    workers = [PostgresRateLimiter() for _ in range(8)]

    def consume(index):
        # Distribute calls over independent limiter instances, as separate
        # application worker processes would do.
        return workers[index % len(workers)].check(prefix + "client", limit, 120)

    with ThreadPoolExecutor(max_workers=24) as pool:
        results = list(pool.map(consume, range(64)))

    accepted = sum(result is None for result in results)
    rejected = sum(result is not None for result in results)
    assert accepted == limit
    assert rejected == 64 - limit
