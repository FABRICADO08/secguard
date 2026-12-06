"""Redact credentials and secret query parameters from persisted scan data."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SECRET_QUERY_KEY = re.compile(
    r"(?:^|[_-])(?:access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|"
    r"client[_-]?secret|x-amz-signature|x-amz-credential|x-amz-security-token|"
    r"token|key|secret|password|passwd|signature|sig|credential|authorization|"
    r"auth|cookie|session|jwt|code)(?:$|[_-])",
    re.IGNORECASE,
)
_URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_REDACTED = "[REDACTED]"


def redact_url(value: str) -> str:
    """Remove user-info, sensitive query values and fragments from a URL."""
    try:
        parsed = urlsplit(str(value))
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return "[invalid URL]"

    if parsed.scheme.lower() not in {"http", "https"} or not host:
        return str(value)

    safe_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    netloc = f"{safe_host}:{port}" if port is not None else safe_host
    query = [
        (key, _REDACTED if _SECRET_QUERY_KEY.search(key) else item)
        for key, item in parse_qsl(parsed.query, keep_blank_values=True)
    ]
    return urlunsplit(
        (parsed.scheme, netloc, parsed.path, urlencode(query, doseq=True), "")
    )


def redact_sensitive_urls(value: Any) -> Any:
    """Recursively redact URL secrets in application, finding and report data."""
    if isinstance(value, Mapping):
        return {key: redact_sensitive_urls(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_sensitive_urls(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_sensitive_urls(item) for item in value)
    if not isinstance(value, str):
        return value

    def replace(match: re.Match[str]) -> str:
        return redact_url(match.group(0))

    return _URL_IN_TEXT.sub(replace, value)
