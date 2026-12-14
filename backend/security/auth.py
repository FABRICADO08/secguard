from __future__ import annotations

import hmac
import logging
from collections.abc import Callable
from functools import wraps
from typing import Any

from flask import g, jsonify, request

from backend.config import settings
from backend.security import api_keys, github_oidc

SCAN = "scan"

ADMIN = "admin"

log = logging.getLogger(__name__)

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
        _api_key_authorized(scope)
        or _master_token_authorized()
        or _local_request_authorized()
    )


def require_scope(scope: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Refuse callers without the master token, local access or an API key holding ``scope``."""
    return lambda view: _guard(view, scope)


def require_api_token(view: Callable[..., Any]) -> Callable[..., Any]:
    return _guard(view, ADMIN)


def _scan_identity_rejection():
    reason = getattr(g, "github_oidc_rejection_reason", "")
    messages = {
        "repository_not_registered": "This exact GitHub repository is not registered as a trusted SecGuard application. Register it in SecGuard, then rerun the workflow on main.",
        "workflow_not_main": "Only a SecGuard workflow running from a branch can upload a report.",
        "workflow_event_not_allowed": "Only schedule, push and workflow_dispatch runs can upload reports.",
        "workflow_file_not_allowed": "The upload must come from .github/workflows/secguard.yml on main.",
        "oidc_audience_mismatch": "The GitHub OIDC audience was not accepted. Update the SecGuard workflow/action to the current version and rerun it.",
        "oidc_issuer_mismatch": "The GitHub OIDC issuer was not accepted. Rerun the workflow with GitHub Actions OIDC enabled.",
        "oidc_token_expired": "The GitHub OIDC token expired before upload. Rerun the workflow.",
        "oidc_token_invalid": "The GitHub OIDC token could not be validated. Rerun the workflow and check its id-token permission.",
        "oidc_repository_missing": "The GitHub OIDC token did not identify a repository.",
    }
    code = reason or "scan_identity_not_trusted"
    error = messages.get(reason, "GitHub Actions scan identity was not accepted. Register this exact repository in SecGuard and upload only from its main-branch SecGuard workflow. For non-GitHub callers, use an active API key with the scan scope.")
    return jsonify({"success": False, "code": code, "error": error}), 401

def _guard(view: Callable[..., Any], scope: str) -> Callable[..., Any]:

    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any):

        try:
            authorized = request_is_authorized(scope)
        except Exception as error:
            if scope == SCAN:
                log.error(
                    "SecGuard scan authorization check failed: exception_type=%s",
                    type(error).__name__,
                )
                return jsonify({
                    "success": False,
                    "code": "scan_authorization_unavailable",
                    "error": "Scan authorization is temporarily unavailable. Retry after the SecGuard service recovers.",
                }), 503
            raise

        if not authorized:
            token = _presented_token()
            if scope == SCAN and token and not token.startswith(api_keys.PREFIX):
                return _scan_identity_rejection()
            if scope == SCAN:
                return jsonify({
                    "success": False,
                    "code": "scan_credentials_invalid",
                    "error": (
                        "Unauthorized. Provide an active API key with the 'scan' scope as "
                        "'Authorization: Bearer <token>' or 'X-API-Key'."
                    ),
                }), 401
            return jsonify({
                "success": False,
                "error": (
                    "Unauthorized. Send SECGUARD_API_TOKEN or an API key with the "
                    f"'{scope}' scope as 'Authorization: Bearer <token>' or 'X-API-Key'."
                ),
            }), 401

        return view(*args, **kwargs)

    return wrapper
