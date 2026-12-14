"""Shared TTL cache for public security-advisory lookups."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from backend.storage import db, scans

_LOCK = threading.RLock()
CACHE_FILE = scans.ROOT / "data" / "advisories" / "cache.json"


def cache_key(source: str, payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return source + ":" + hashlib.sha256(encoded).hexdigest()


def _init_schema(connection) -> None:
    with connection.cursor() as cursor:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS advisory_cache (
                cache_key TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                data JSONB NOT NULL,
                fetched_at TIMESTAMPTZ NOT NULL,
                expires_at TIMESTAMPTZ NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS advisory_cache_expiry ON advisory_cache (expires_at)")


def _read_file() -> dict[str, dict[str, Any]]:
    try:
        payload = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _write_file(entries: dict[str, dict[str, Any]]) -> None:
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = CACHE_FILE.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(entries, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    temporary.replace(CACHE_FILE)


def _entry(data: Any, source: str, fetched_at: datetime, expires_at: datetime) -> dict[str, Any]:
    return {
        "source": source,
        "data": data,
        "fetched_at": fetched_at.astimezone(UTC).isoformat(),
        "expires_at": expires_at.astimezone(UTC).isoformat(),
    }


def get(key: str, now: datetime | None = None) -> dict[str, Any] | None:
    current = now or datetime.now(UTC)
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(
                "SELECT source, data, fetched_at, expires_at FROM advisory_cache WHERE cache_key = %s",
                (key,),
            )
            row = cursor.fetchone()
            if row is None:
                return None
            source, data, fetched_at, expires_at = row
            if expires_at <= current:
                cursor.execute("DELETE FROM advisory_cache WHERE cache_key = %s", (key,))
                return None
            return _entry(db._as_dict(data), source, fetched_at, expires_at)
    with _LOCK:
        entries = _read_file()
        item = entries.get(key)
        if not isinstance(item, dict):
            return None
        try:
            expires_at = datetime.fromisoformat(item["expires_at"])
        except (KeyError, TypeError, ValueError):
            entries.pop(key, None)
            _write_file(entries)
            return None
        if expires_at <= current:
            entries.pop(key, None)
            _write_file(entries)
            return None
        return item


def set(
    key: str,
    source: str,
    data: Any,
    ttl_seconds: int = 21600,
    now: datetime | None = None,
) -> None:
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    fetched_at = now or datetime.now(UTC)
    expires_at = fetched_at + timedelta(seconds=ttl_seconds)
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO advisory_cache (cache_key, source, data, fetched_at, expires_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (cache_key) DO UPDATE SET
                    source = EXCLUDED.source, data = EXCLUDED.data,
                    fetched_at = EXCLUDED.fetched_at, expires_at = EXCLUDED.expires_at
                """,
                (key, source, json.dumps(data, ensure_ascii=False), fetched_at, expires_at),
            )
        return
    with _LOCK:
        entries = _read_file()
        entries[key] = _entry(data, source, fetched_at, expires_at)
        _write_file(entries)


def invalidate(key: str | None = None) -> int:
    """Invalidate one entry or the complete advisory cache."""
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            if key:
                cursor.execute("DELETE FROM advisory_cache WHERE cache_key = %s", (key,))
            else:
                cursor.execute("DELETE FROM advisory_cache")
            return max(0, int(cursor.rowcount))
    with _LOCK:
        entries = _read_file()
        before = len(entries)
        if key:
            entries.pop(key, None)
        else:
            entries.clear()
        _write_file(entries)
        return before - len(entries)


def prune(now: datetime | None = None) -> int:
    """Remove expired cache entries and return the number removed."""
    current = now or datetime.now(UTC)
    if db.use_database():
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("DELETE FROM advisory_cache WHERE expires_at <= %s", (current,))
            return max(0, int(cursor.rowcount))
    with _LOCK:
        entries = _read_file()
        expired = []
        for key, item in entries.items():
            try:
                if datetime.fromisoformat(item["expires_at"]) <= current:
                    expired.append(key)
            except (KeyError, TypeError, ValueError):
                expired.append(key)
        for key in expired:
            entries.pop(key, None)
        if expired:
            _write_file(entries)
        return len(expired)
