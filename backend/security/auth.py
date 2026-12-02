from __future__ import annotations

import hmac
from collections.abc import Callable
from functools import wraps
from typing import Any

from flask import g, jsonify, request

from backend.config import settings
from backend.security import access_control, api_keys, github_auth, github_oidc

SCAN = "scan"

ADMIN = "admin"

LOOPBACK_ADDRESSES = frozenset({"127.0.0.1", "::1", "localhost"})

FORWARDING_HEADERS = (
    "X-Forwarded-For",
    "X-Real-IP",
    "Forwarded",
)


def _presented_token() -> str:
    header = request.headers.get("Authorization", "")

    if header.lower().startswith("bearer "):
        return header[7:].strip()

    return request.headers.get("X-API-Key", "").strip()


def presented_key() -> dict[str, Any] | None:
    """The active API key presented with this request, if any."""
    if "api_key" not in g:
        token = _presented_token()
        g.api_key = api_keys.lookup(token) if token.startswith(api_keys.PREFIX) else None
    return g.api_key


def _github_administrator_authorized(scope: str) -> bool:
    if scope != ADMIN or not github_auth.enabled():
        return False
    user = github_auth.current_user()
    return bool(user and access_control.is_administrator(user.login))


def _api_key_authorized(scope: str) -> bool:
    if not _presented_token().startswith(api_keys.PREFIX):
        return False
    key = presented_key()
    return bool(key and (scope in key["scopes"] or ADMIN in key["scopes"]))


def _master_token_authorized() -> bool:
    if not settings.API_TOKEN:
        return False
    return hmac.compare_digest(_presented_token(), settings.API_TOKEN)


def _local_request_authorized() -> bool:
    if _presented_token().startswith(api_keys.PREFIX):
        return False
    if settings.API_TOKEN or any(header in request.headers for header in FORWARDING_HEADERS):
        return False
    return (request.remote_addr or "") in LOOPBACK_ADDRESSES


def request_is_authorized(scope: str = ADMIN) -> bool:
    """Check trusted scan, administrator, API-key, master-token or loopback access."""
    if scope == SCAN and github_oidc.request_is_trusted_scan():
        return True
    return (
        _github_administrator_authorized(scope)
        or _api_key_authorized(scope)
        or _master_token_authorized()
        or _local_request_authorized()
    )


def require_scope(scope: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Refuse callers without the master token, local access or an API key holding ``scope``."""
    return lambda view: _guard(view, scope)


def require_api_token(view: Callable[..., Any]) -> Callable[..., Any]:
    return _guard(view, ADMIN)


def _guard(view: Callable[..., Any], scope: str) -> Callable[..., Any]:

    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any):

        if not request_is_authorized(scope):

            return jsonify(
                {
                    "success":
                        False,

                    "error":
                        "Unauthorized. Send SECGUARD_API_TOKEN or an API key with the "
                        f"'{scope}' scope as 'Authorization: Bearer <token>' or 'X-API-Key'.",
                }
            ), 401

        return view(*args, **kwargs)

    return wrapper
