"""Validate GitHub Actions OIDC identities for registered repository scan uploads."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

import jwt
from flask import g, has_request_context, request

from backend.storage import portfolio_settings

ISSUER = "https://token.actions.githubusercontent.com"
AUDIENCE = "api://secguard"
JWKS_URL = f"{ISSUER}/.well-known/jwks"
DOCUMENT = "github_oidc_trust"
DEFAULT_BRANCHES_DOCUMENT = "github_oidc_default_branches"


def _normalized_repositories(values: set[str]) -> set[str]:
    return {
        str(value or "").strip().lower()
        for value in values
        if str(value or "").strip()
    }


def _set_repository_user_trust(
    repositories: dict[str, Any], key: str, owner: str, eligible: bool
) -> bool:
    current = set(repositories.get(key) or [])
    updated = current | {owner} if eligible else current - {owner}
    if updated == current:
        return False
    if updated:
        repositories[key] = sorted(updated)
    else:
        repositories.pop(key, None)
    return True


def _sync_repository_trust(
    repositories: dict[str, Any],
    registered: set[str],
    eligible: set[str],
    owner: str,
) -> bool:
    changed = False
    for key in sorted(registered):
        if _set_repository_user_trust(repositories, key, owner, key in eligible):
            changed = True
    return changed


def _sync_default_branches(registered: set[str], default_branches: dict[str, str]) -> None:
    branch_data = dict(portfolio_settings.load(DEFAULT_BRANCHES_DOCUMENT).get("branches") or {})
    normalized = {
        str(key).strip().lower(): str(value).strip()
        for key, value in default_branches.items()
        if str(key).strip() and str(value).strip()
    }
    changed = False
    for key in registered:
        value = normalized.get(key)
        if value and branch_data.get(key) != value:
            branch_data[key] = value
            changed = True
    if changed:
        portfolio_settings.save(DEFAULT_BRANCHES_DOCUMENT, {"branches": branch_data})


def sync_registered_repositories(
    registered: set[str],
    eligible: set[str],
    user: str,
    default_branches: dict[str, str] | None = None,
) -> None:
    """Backfill OIDC trust for a user's existing registrations and revoke stale access."""
    if not user:
        return
    registered_names = _normalized_repositories(registered)
    eligible_names = _normalized_repositories(eligible)
    data = portfolio_settings.load(DOCUMENT)
    repositories = dict(data.get("repositories") or {})
    if _sync_repository_trust(repositories, registered_names, eligible_names, user.lower()):
        portfolio_settings.save(DOCUMENT, {"repositories": repositories})
    if default_branches is not None:
        _sync_default_branches(registered_names, default_branches)


def trust_repository(repository: str, user: str, default_branch: str = "main") -> None:
    key = repository.strip().lower()
    if key:
        sync_registered_repositories({key}, {key}, user, {key: default_branch})


def untrust_repository(repository: str, user: str) -> None:
    key = repository.strip().lower()
    if key:
        sync_registered_repositories({key}, set(), user)


def _trusted(repository: str) -> bool:
    data = portfolio_settings.load(DOCUMENT)
    return bool((data.get("repositories") or {}).get(repository.lower()))


def repository_is_trusted(repository: str) -> bool:
    """Whether the repository is registered for trusted scan-result uploads."""
    return _trusted(str(repository or "").strip())


def _default_branch(repository: str) -> str:
    data = portfolio_settings.load(DEFAULT_BRANCHES_DOCUMENT)
    return str((data.get("branches") or {}).get(repository.lower()) or "main")


@lru_cache(maxsize=1)
def _jwk_client():
    return jwt.PyJWKClient(JWKS_URL, cache_keys=True, lifespan=3600)


def _accepted_audiences(legacy_audience: str | None) -> list[str]:
    values = [AUDIENCE]
    if legacy_audience and legacy_audience not in values:
        values.append(legacy_audience)
    return values


def _jwt_failure_code(error: Exception) -> str:
    if isinstance(error, jwt.InvalidAudienceError):
        return "oidc_audience_mismatch"
    if isinstance(error, jwt.InvalidIssuerError):
        return "oidc_issuer_mismatch"
    if isinstance(error, jwt.ExpiredSignatureError):
        return "oidc_token_expired"
    return "oidc_token_invalid"


def _claims_rejection_reason(claims: dict[str, Any]) -> str:
    repository = str(claims.get("repository") or "").lower()
    ref = str(claims.get("ref") or "")
    default_branch = _default_branch(repository) if repository else ""
    expected_ref = f"refs/heads/{default_branch}" if default_branch else ""
    expected_workflow = f"{claims.get('repository')}/.github/workflows/secguard.yml@{expected_ref}"
    checks = {
        "oidc_repository_missing": not repository,
        "repository_not_registered": bool(repository) and not _trusted(repository),
        "workflow_not_main": not expected_ref or ref != expected_ref,
        "workflow_event_not_allowed": claims.get("event_name") not in {"schedule", "workflow_dispatch", "push", "workflow_run"},
        "workflow_file_not_allowed": claims.get("workflow_ref") != expected_workflow,
    }
    return next((code for code, rejected in checks.items() if rejected), "")


def verify_request_diagnostic(token: str, legacy_audience: str | None = None) -> tuple[dict[str, Any] | None, str]:
    """Return trusted claims or a safe rejection reason without exposing token data."""
    try:
        signing_key = _jwk_client().get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token, signing_key.key, algorithms=["RS256"],
            audience=_accepted_audiences(legacy_audience), issuer=ISSUER,
            options={"require": ["exp", "iat", "iss", "aud", "repository", "ref", "event_name", "workflow_ref"]},
        )
    except (jwt.PyJWTError, ValueError, TypeError) as error:
        return None, _jwt_failure_code(error)
    reason = _claims_rejection_reason(claims)
    return (None, reason) if reason else (claims, "")


def verify_request(token: str, audience: str) -> dict[str, Any] | None:
    """Return trusted claims; accept the fixed audience and a legacy host audience."""
    claims, reason = verify_request_diagnostic(token, audience)
    if has_request_context():
        g.github_oidc_rejection_reason = reason
    return claims

def request_claims() -> dict[str, Any] | None:
    """Return verified claims for a registered repository's SecGuard workflow on a branch."""
    header = request.headers.get("Authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    token = header[7:].strip()
    if not token or token.startswith("sgk_"):
        return None
    return verify_request(token, request.host_url.rstrip("/"))


def request_is_trusted_scan() -> bool:
    return request_claims() is not None
