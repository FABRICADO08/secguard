"""Serialize concurrent uploads of the same repository report across workers."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Iterator
from contextlib import contextmanager

from backend.storage import db

_LOCK_GUARD = threading.Lock()
_LOCAL_LOCKS: dict[str, threading.Lock] = {}


def _postgres_lock_id(fingerprint: str) -> int:
    """Map a report fingerprint to a signed PostgreSQL advisory-lock key."""
    digest = hashlib.sha256(fingerprint.encode("utf-8")).digest()[:8]
    return int.from_bytes(digest, byteorder="big", signed=True)


@contextmanager
def report_upload_lock(fingerprint: str) -> Iterator[bool]:
    """Acquire a non-blocking lock for one report, shared across app instances.

    Production uses a session-level PostgreSQL advisory lock. Local file-store
    development uses a process lock. A duplicate request never waits while
    holding a web worker; callers return a retryable response instead.
    """
    if db.use_database():
        connection = db._connect()
        cursor = connection.cursor()
        lock_id = _postgres_lock_id(fingerprint)
        acquired = False
        try:
            cursor.execute("SELECT pg_try_advisory_lock(%s)", (lock_id,))
            row = cursor.fetchone()
            acquired = bool(row and row[0])
            if acquired:
                connection.commit()
            yield acquired
        finally:
            if acquired:
                try:
                    cursor.execute("SELECT pg_advisory_unlock(%s)", (lock_id,))
                    connection.commit()
                except Exception:
                    # Closing the session also releases its session-level locks.
                    pass
            connection.close()
        return

    with _LOCK_GUARD:
        lock = _LOCAL_LOCKS.setdefault(fingerprint, threading.Lock())
    acquired = lock.acquire(blocking=False)
    try:
        yield acquired
    finally:
        if acquired:
            lock.release()
