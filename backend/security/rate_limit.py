from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from functools import wraps
from typing import Any

from flask import jsonify, request

from backend.config import settings
from backend.storage import db

LOG = logging.getLogger(__name__)


class RateLimitBackendUnavailable(RuntimeError):
    """The shared rate-limit store is unavailable in a deployment that requires it."""


class RateLimiter:
    """
    In-process fixed-window limiter keyed by caller.

    Used only for local development. It cannot enforce a global budget across
    multiple workers or instances.
    """

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._last_sweep = time.monotonic()

    def _sweep(self, now: float, window: int) -> None:
        if now - self._last_sweep < window:
            return

        self._last_sweep = now
        for key, hits in list(self._hits.items()):
            while hits and now - hits[0] >= window:
                hits.popleft()
            if not hits:
                del self._hits[key]

    def check(self, key: str, limit: int, window: int) -> float | None:
        if limit <= 0 or window <= 0:
            return None

        now = time.monotonic()
        with self._lock:
            self._sweep(now, window)
            hits = self._hits[key]
            while hits and now - hits[0] >= window:
                hits.popleft()
            if len(hits) >= limit:
                return window - (now - hits[0])
            hits.append(now)
        return None

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._last_sweep = time.monotonic()

    def tracked_clients(self) -> int:
        with self._lock:
            return len(self._hits)


limiter = RateLimiter()


def _init_schema(connection) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS rate_limits (
                key TEXT PRIMARY KEY,
                window_start DOUBLE PRECISION NOT NULL,
                hits INTEGER NOT NULL
            )
            """
        )


# Atomic upsert: concurrent workers cannot both consume the last available hit.
_COUNT_HIT = """
    INSERT INTO rate_limits (key, window_start, hits) VALUES (%s, %s, 1)
    ON CONFLICT (key) DO UPDATE SET
        hits = CASE WHEN EXCLUDED.window_start > rate_limits.window_start
                    THEN 1 ELSE rate_limits.hits + 1 END,
        window_start = GREATEST(rate_limits.window_start, EXCLUDED.window_start)
    WHERE EXCLUDED.window_start > rate_limits.window_start OR rate_limits.hits < %s
    RETURNING hits
"""


class PostgresRateLimiter:
    """Fixed-window counters in Postgres, shared by every worker and instance."""

    def __init__(self) -> None:
        self._last_sweep = 0.0
        self._blocked: dict[str, float] = {}
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window: int) -> float | None:
        if limit <= 0 or window <= 0:
            return None

        now = time.time()
        window_start = float(int(now // window) * window)
        with self._lock:
            blocked_until = self._blocked.get(key, 0.0)
            if blocked_until > now:
                return blocked_until - now
            sweep = now - self._last_sweep >= window
            if sweep:
                self._last_sweep = now
                self._blocked = {name: until for name, until in self._blocked.items() if until > now}

        full_window = self._count(key, window_start, limit, sweep)
        if full_window is None:
            return None

        with self._lock:
            self._blocked[key] = full_window + window
        return full_window + window - now

    @staticmethod
    def _count(key: str, window_start: float, limit: int, sweep: bool) -> float | None:
        with db._connection(init=_init_schema) as connection, connection.cursor() as cursor:
            cursor.execute(_COUNT_HIT, (key, window_start, limit))
            refused = cursor.fetchone() is None
            if refused:
                cursor.execute("SELECT window_start FROM rate_limits WHERE key = %s", (key,))
                row = cursor.fetchone()
                if row is not None:
                    window_start = max(window_start, float(row[0]))
            if sweep:
                cursor.execute("DELETE FROM rate_limits WHERE window_start < %s", (window_start,))
        return window_start if refused else None


shared_limiter = PostgresRateLimiter()


def _check(key: str) -> float | None:
    limit, window = settings.RATE_LIMIT_REQUESTS, settings.RATE_LIMIT_WINDOW_SECONDS

    # A process-local counter is acceptable for a single-process development
    # server only. In production it would let each worker/instance have its own
    # budget, so never silently downgrade when Postgres is absent or unhealthy.
    if not db.use_database():
        if settings.PRODUCTION:
            raise RateLimitBackendUnavailable("Shared rate limiting requires Postgres in production.")
        LOG.debug("Using process-local rate limiting (development only)")
        return limiter.check(key, limit, window)

    try:
        return shared_limiter.check(key, limit, window)
    except Exception as error:  # noqa: BLE001 - fail closed without leaking connection details
        LOG.error("Shared rate-limit backend unavailable (%s)", type(error).__name__)
        if settings.PRODUCTION:
            raise RateLimitBackendUnavailable("Shared rate-limit backend is unavailable.") from error
        LOG.warning("Using process-local rate limiting as a development fallback")
        return limiter.check(key, limit, window)


def _authenticated_rate_limit_identity() -> str:
    try:
        from backend.security.github_auth import current_user

        user = current_user()
        return str(getattr(user, "login", "") or "").strip().lower()
    except Exception:  # noqa: BLE001 - fall back to the caller address if session lookup fails
        return ""


def _rate_limit_resource(kwargs: dict[str, Any]) -> str:
    owner = str(kwargs.get("owner") or "").strip().lower()
    name = str(kwargs.get("name") or "").strip().lower()
    application_id = str(kwargs.get("application_id") or "").strip()
    if owner and name:
        return f"repo:{owner}/{name}"
    if application_id:
        return f"application:{application_id}"
    return ""


def _rate_limit_keys(view: Callable[..., Any], kwargs: dict[str, Any]) -> list[str]:
    """Use a signed-in identity where available and add a repository/application scope."""
    identity = _authenticated_rate_limit_identity()
    caller = f"user:{identity}" if identity else f"ip:{request.remote_addr or 'unknown'}"
    base = f"{view.__name__}:{caller}"
    resource = _rate_limit_resource(kwargs)
    return [base, f"{base}:{resource}"] if resource else [base]


def rate_limited(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any):
        try:
            retry_after = None
            for key in _rate_limit_keys(view, kwargs):
                retry_after = _check(key)
                if retry_after is not None:
                    break
        except RateLimitBackendUnavailable:
            response = jsonify({
                "success": False,
                "error": "Rate limiting is temporarily unavailable. Please retry shortly.",
                "reason": "rate_limit_unavailable",
            })
            response.headers["Retry-After"] = "30"
            return response, 503

        if retry_after is not None:
            seconds = max(1, int(retry_after) + 1)
            response = jsonify({
                "success": False,
                "error": f"Too many requests. Retry in {seconds} seconds.",
                "reason": "rate_limited",
            })
            response.headers["Retry-After"] = str(seconds)
            return response, 429

        return view(*args, **kwargs)

    return wrapper
