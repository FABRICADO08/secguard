"""Serialize concurrent uploads of the same repository report across workers."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Iterator
from contextlib import contextmanager

from backend.storage import db

_LOCK_GUARD = threading.Lock()
_LOCAL_LOCKS: dict[str, threading.Lock] = {}


class ReportUploadLockUnavailable(RuntimeError):
    """The shared report-lock backend could not grant or inspect a lock."""


def _postgres_lock_id(fingerprint: str) -> int:
    """Map a report fingerprint to a signed PostgreSQL advisory-lock key."""
    digest = hashlib.sha256(fingerprint.encode("utf-8")).digest()[:8]
    return int.from_bytes(digest, byteorder="big", signed=True)


def _database_enabled() -> bool:
    try:
        return db.use_database()
    except Exception as error:
        raise ReportUploadLockUnavailable("Could not select the report-lock backend.") from error


def _open_database_connection():
    try:
        return db._connect()
    except Exception as error:
        raise ReportUploadLockUnavailable("Could not connect to the report-lock backend.") from error


def _try_postgres_lock(connection, fingerprint: str):
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT pg_try_advisory_lock(%s)", (_postgres_lock_id(fingerprint),))
        row = cursor.fetchone()
        acquired = bool(row and row[0])
        if acquired:
            connection.commit()
        return cursor, acquired
    except Exception as error:
        raise ReportUploadLockUnavailable("Could not acquire the PostgreSQL report lock.") from error


def _release_postgres_lock(connection, cursor, fingerprint: str, acquired: bool) -> None:
    if not acquired:
        return
    try:
        cursor.execute("SELECT pg_advisory_unlock(%s)", (_postgres_lock_id(fingerprint),))
        connection.commit()
    except Exception:
        # Closing the session also releases its session-level lock.
        pass


@contextmanager
def _postgres_report_upload_lock(fingerprint: str) -> Iterator[bool]:
    connection = _open_database_connection()
    cursor = None
    acquired = False
    try:
        cursor, acquired = _try_postgres_lock(connection, fingerprint)
        yield acquired
    finally:
        if cursor is not None:
            _release_postgres_lock(connection, cursor, fingerprint, acquired)
        try:
            connection.close()
        except Exception:
            # Do not turn a completed report persistence into a retryable upload.
            pass


@contextmanager
def _local_report_upload_lock(fingerprint: str) -> Iterator[bool]:
    with _LOCK_GUARD:
        lock = _LOCAL_LOCKS.setdefault(fingerprint, threading.Lock())
    acquired = lock.acquire(blocking=False)
    try:
        yield acquired
    finally:
        if acquired:
            lock.release()


@contextmanager
def report_upload_lock(fingerprint: str) -> Iterator[bool]:
    """Acquire a non-blocking lock for one report, shared across app instances.

    Production uses a session-level PostgreSQL advisory lock. Local file-store
    development uses a process lock. A duplicate request never waits while
    holding a web worker; callers return a retryable response instead.
    """
    if _database_enabled():
        with _postgres_report_upload_lock(fingerprint) as acquired:
            yield acquired
        return
    with _local_report_upload_lock(fingerprint) as acquired:
        yield acquired
