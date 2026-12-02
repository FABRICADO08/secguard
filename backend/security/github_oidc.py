"""Validate GitHub Actions OIDC identities for registered repository scan uploads."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

import jwt
from flask import request

from backend.storage import portfolio_settings

ISSUER = "https://token.actions.githubusercontent.com"
JWKS_URL = f"{ISSUER}/.well-known/jwks"
DOCUMENT = "github_oidc_trust"


def trust_repository(repository: str, user: str) -> None:
    key = repository.strip().lower()
    if not key or not user:
        return
    data = portfolio_settings.load(DOCUMENT)
    repositories = dict(data.get("repositories") or {})
    users = set(repositories.get(key) or [])
    users.add(user.lower())
    repositories[key] = sorted(users)
    portfolio_settings.save(DOCUMENT, {"repositories": repositories})


def untrust_repository(repository: str, user: str) -> None:
    key = repository.strip().lower()
    data = portfolio_settings.load(DOCUMENT)
    repositories = dict(data.get("repositories") or {})
    users = set(repositories.get(key) or [])
    users.discard(user.lower())
    if users:
        repositories[key] = sorted(users)
    else:
        repositories.pop(key, None)
    portfolio_settings.save(DOCUMENT, {"repositories": repositories})


def _trusted(repository: str) -> bool:
    data = portfolio_settings.load(DOCUMENT)
    return bool((data.get("repositories") or {}).get(repository.lower()))


@lru_cache(maxsize=1)
def _jwk_client():
    return jwt.PyJWKClient(JWKS_URL, cache_keys=True, lifespan=3600)


def verify_request(token: str, audience: str) -> dict[str, Any] | None:
    """Return trusted claims only for registered repos scanning the main branch."""
    try:
        signing_key = _jwk_client().get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=audience,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "iss", "aud", "repository", "ref", "event_name", "workflow_ref"]},
        )
        repository = str(claims.get("repository") or "").lower()
        expected_workflow = f"{claims.get('repository')}/.github/workflows/secguard.yml@refs/heads/main"
        if (
            not repository
            or not _trusted(repository)
            or claims.get("ref") != "refs/heads/main"
            or claims.get("event_name") not in {"schedule", "workflow_dispatch"}
            or claims.get("workflow_ref") != expected_workflow
        ):
            return None
        return claims
    except (jwt.PyJWTError, ValueError, TypeError):
        return None


def request_is_trusted_scan() -> bool:
    header = request.headers.get("Authorization", "")
    if not header.lower().startswith("bearer "):
        return False
    token = header[7:].strip()
    if not token or token.startswith("sgk_") or token.count(".") != 2:
        return False
    return verify_request(token, request.host_url.rstrip("/")) is not None
