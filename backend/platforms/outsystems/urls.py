"""Safe rendering helpers for external service endpoints."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit


def redact_endpoint(value: str) -> str:
    """Remove URL user-info, query parameters and fragments before persistence."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
        hostname = parts.hostname
        if not parts.scheme or not hostname:
            return "[endpoint omitted: invalid or relative URL]"
        host = f"[{hostname}]" if ":" in hostname else hostname
        try:
            port = parts.port
        except ValueError:
            port = None
        netloc = f"{host}:{port}" if port else host
        return urlunsplit((parts.scheme.lower(), netloc, parts.path, "", ""))
    except ValueError:
        return "[endpoint omitted: invalid URL]"
