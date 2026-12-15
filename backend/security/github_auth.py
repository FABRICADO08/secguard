"""
Sign in with GitHub and decide which repository results a user may see.

The OAuth handshake spans two requests that may land on different workers —
and the container may restart between them — so pending state and signed-in
sessions are kept in the shared store (backend.storage.sessions); the
cookie only carries a random session id, never the GitHub token.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import requests
from flask import (
    Blueprint,
    jsonify,
    redirect,
    request,
    send_from_directory,
    session,
)

from backend.config import settings
from backend.config.observability import current_request_id
from backend.security.github_checks import REQUIRED_CHECK_NAME, diagnose_required_check
from backend.portfolio.teams import granted
from backend.storage import audit, sessions as session_store
from backend.storage import teams as team_store

TIMEOUT = 15

MAX_REPOSITORY_PAGES = 10

blueprint = Blueprint("github_auth", __name__)

logger = logging.getLogger("secguard.auth")

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"

LOGIN_PAGE = "login.html"

DEFAULT_LANDING = "/dashboard.html"

# Pages a sign-in may return to; anything else lands on Portfolio.
LANDING_PAGES = frozenset(
    page.name for page in FRONTEND.glob("*.html") if page.name != LOGIN_PAGE
)


@dataclass
class GitHubUser:
    """Authenticated GitHub profile and repositories visible to that user."""

    login: str
    name: str
    avatar_url: str
    token: str
    repositories: dict[str, dict[str, Any]] = field(default_factory=dict)
    expires: float = 0.0
    user_id: int = 0


def enabled() -> bool:
    """Whether GitHub OAuth credentials are configured."""
    return bool(settings.GITHUB_CLIENT_ID and settings.GITHUB_CLIENT_SECRET)


# --------------------------------------------------------------------- codec
#
# Session payloads cross processes as JSON. Only JSON types may be stored.


def _encode(user: GitHubUser) -> dict[str, Any]:
    return {
        "login": user.login,
        "name": user.name,
        "avatar_url": user.avatar_url,
        "token": user.token,
        "repositories": user.repositories,
        "expires": user.expires,
        "user_id": user.user_id,
    }


def _decode(payload: dict[str, Any]) -> GitHubUser:
    return GitHubUser(
        login=str(payload.get("login") or ""),
        name=str(payload.get("name") or ""),
        avatar_url=str(payload.get("avatar_url") or ""),
        token=str(payload.get("token") or ""),
        repositories=dict(payload.get("repositories") or {}),
        expires=float(payload.get("expires") or 0),
        user_id=(payload.get("user_id") if type(payload.get("user_id")) is int and payload.get("user_id") > 0 else 0),
    )


def github_request(method: str, url: str, **kwargs: Any) -> requests.Response:
    """Issue an HTTP request with the shared GitHub request timeout."""
    return requests.request(method, url, timeout=TIMEOUT, **kwargs)


def _api(method: str, path: str, token: str, **kwargs: Any) -> requests.Response:
    return github_request(
        method,
        f"{settings.GITHUB_API_URL}{path}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        **kwargs,
    )


def fetch_repositories(token: str) -> dict[str, dict[str, Any]]:
    """Every repository the token's user can read, keyed by lower-case full name."""

    repositories: dict[str, dict[str, Any]] = {}

    for page in range(1, MAX_REPOSITORY_PAGES + 1):
        response = _api(
            "GET",
            "/user/repos",
            token,
            params={"per_page": 100, "page": page, "affiliation": "owner,collaborator,organization_member"},
        )

        response.raise_for_status()

        items = response.json()

        for item in items:
            permissions = item.get("permissions") or {}

            if not permissions.get("pull"):
                continue

            repositories[str(item["full_name"]).lower()] = {
                "name": item["full_name"],
                "private": bool(item.get("private")),
                "html_url": item.get("html_url") or "",
                "default_branch": item.get("default_branch") or "main",
                "description": item.get("description") or "",
                "can_trigger": bool(permissions.get("push") or permissions.get("admin")),
            }

        if len(items) < 100:
            break

    return repositories


def current_user() -> GitHubUser | None:
    """Load the signed-in user from the session store, if available."""
    session_id = session.get("sid")

    if not session_id:
        return None

    payload = session_store.get("user", session_id)

    if payload is None:
        return None

    return _decode(payload)


def repository_name(application: dict[str, Any]) -> str:
    """Repository full name of a stored application or a listing entry."""

    value = application.get("repository")

    if isinstance(value, dict):
        value = (value.get("repository") or {}).get("name")

    return str(value or "")


def readable_keys(user: GitHubUser) -> set[str]:
    """Repositories the user can read on GitHub plus applications granted through team membership."""
    return set(user.repositories) | granted(user.login, team_store.load())


def can_view(application: dict[str, Any]) -> bool:
    """Allow every authenticated SecGuard user to view every stored application."""
    return not enabled() or current_user() is not None


def visible(applications: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Share the full portfolio with signed-in users, but never anonymous visitors."""
    if enabled() and current_user() is None:
        return []
    return applications


def _callback_url() -> str:
    """
    The redirect_uri sent to GitHub. It must match the callback URL
    registered on the OAuth app exactly, so it is always the fixed
    /auth/github/callback route; SECGUARD_GITHUB_CALLBACK_URL overrides
    the public address when it cannot be derived from the request.
    """

    return settings.GITHUB_CALLBACK_URL or f"{request.host_url.rstrip('/')}/auth/github/callback"


def safe_next(value: str) -> str:
    """The SecGuard page to return to after sign-in, never another site."""

    page = _landing_page(value)
    if page is None:
        return DEFAULT_LANDING

    query = urlencode(parse_qsl(urlsplit(str(value or "")).query))
    return f"/{page}?{query}" if query else f"/{page}"


def _landing_page(value: str) -> str | None:
    raw = str(value or "")
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc or not raw.startswith("/"):
        return None

    name = parts.path.lstrip("/") or "index.html"
    return next((page for page in LANDING_PAGES if page == name), None)


def _sign_in_failed(status: int):
    """Send the browser back to the sign-in page, which explains the failure."""

    return send_from_directory(FRONTEND, LOGIN_PAGE), status



def _audit_identity_event(action: str, user: GitHubUser, method: str, path: str) -> None:
    """Record a successful identity lifecycle event without storing credentials or login PII."""
    subject_id = user.user_id if user.user_id > 0 else None
    try:
        audit.record({
            "at": time.time(),
            "actor": f"github:{subject_id}" if subject_id else "github:legacy-session",
            "action": action,
            "target": f"github-user:{subject_id}" if subject_id else "github-session",
            "method": method,
            "path": path,
            "status": 200 if action in {"auth.github.logout", "auth.github.sessions.revoke_all"} else 302,
            "outcome": "success",
            "address": "",
            "request_id": current_request_id(),
            "metadata": {"provider": "github", "subject_id": subject_id},
        })
    except Exception as error:
        logger.error(
            "Could not record GitHub identity lifecycle event (%s).",
            type(error).__name__,
        )


def _not_configured():
    return jsonify({"success": False, "error": "GitHub sign-in is not configured."}), 404


@blueprint.get("/auth/github/login")
def login():
    """Start the OAuth authorization-code flow with PKCE."""
    if not enabled():
        return _not_configured()

    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

    # The callback may reach another worker or a restarted container, so the
    # handshake state cannot travel in the signed cookie (Flask cookies are
    # not shared across workers and a new key is drawn on restart when
    # SECGUARD_SECRET_KEY is unset) — keep it in the shared store instead.
    try:
        session_store.put(
            "pending",
            state,
            {
                "verifier": verifier,
                "next": safe_next(request.args.get("next", "")),
                "expires": time.time() + session_store.PENDING_TTL_SECONDS,
            },
        )
    except Exception:
        # Typically an unreachable database or an unwritable data/ folder.
        # Log the cause for the operator and show the sign-in page rather
        # than a bare 500.
        logger.exception("Could not store the GitHub sign-in state")
        return _sign_in_failed(503)

    query = urlencode(
        {
            "client_id": settings.GITHUB_CLIENT_ID,
            "redirect_uri": _callback_url(),
            "scope": settings.GITHUB_SCOPES,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )

    return redirect(f"{settings.GITHUB_URL}/login/oauth/authorize?{query}")


def _exchange_code(code: str, verifier: str) -> str:
    exchange = github_request(
        "POST",
        f"{settings.GITHUB_URL}/login/oauth/access_token",
        headers={"Accept": "application/json"},
        data={
            "client_id": settings.GITHUB_CLIENT_ID,
            "client_secret": settings.GITHUB_CLIENT_SECRET,
            "code": code,
            "redirect_uri": _callback_url(),
            "code_verifier": verifier,
        },
    )
    return str((exchange.json() or {}).get("access_token") or "")


def _github_profile_and_repositories(token: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    profile_response = _api("GET", "/user", token)
    profile_response.raise_for_status()
    return profile_response.json(), fetch_repositories(token)

def _store_github_session(
    profile: dict[str, Any], token: str, repositories: list[dict[str, Any]]
) -> str:
    user_id = profile.get("id")
    if type(user_id) is not int or user_id <= 0:
        raise ValueError("GitHub profile did not include an immutable numeric user ID.")
    session_id = secrets.token_urlsafe(32)
    session_store.put(
        "user",
        session_id,
        _encode(
            GitHubUser(
                login=str(profile.get("login") or ""),
                name=str(profile.get("name") or ""),
                avatar_url=str(profile.get("avatar_url") or ""),
                token=token,
                repositories=repositories,
                expires=time.time() + settings.SESSION_HOURS * 3600,
                user_id=user_id,
            )
        ),
    )
    session.clear()
    session["sid"] = session_id
    return session_id


class SignInError(Exception):
    """A sign-in step failed; ``status`` is the HTTP status to answer with."""

    def __init__(self, status: int):
        super().__init__(status)
        self.status = status


def _take_pending(state: str, code: str) -> dict[str, Any]:
    """Consume the handshake saved by /login; popping makes it single-use."""
    if not state or not code:
        raise SignInError(400)

    try:
        pending = session_store.pop("pending", state)
    except Exception:
        logger.exception("Could not read the GitHub sign-in state")
        raise SignInError(503)

    # Expired or forged handshakes fail closed.
    if pending is None:
        raise SignInError(400)

    return pending


def _fetch_profile(code: str, verifier: str) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    try:
        token = _exchange_code(code, verifier)
        if not token:
            raise SignInError(400)
        profile, repositories = _github_profile_and_repositories(token)
    except (requests.RequestException, ValueError):
        raise SignInError(502)

    return token, profile, repositories


def _save_session(profile: dict[str, Any], token: str, repositories: list[dict[str, Any]]) -> None:
    try:
        _store_github_session(profile, token, repositories)
    except Exception:
        logger.exception("Could not store the GitHub session")
        raise SignInError(503)


@blueprint.get("/auth/github/callback", strict_slashes=False)
def callback():
    """Validate OAuth state, exchange the code, and persist the session."""
    if not enabled():
        return _not_configured()

    code = request.args.get("code", "")

    try:
        pending = _take_pending(request.args.get("state", ""), code)
        token, profile, repositories = _fetch_profile(code, str(pending.get("verifier") or ""))
        _save_session(profile, token, repositories)
        signed_in_user = current_user()
        if signed_in_user is not None:
            _audit_identity_event("auth.github.sign_in", signed_in_user, "GET", "/auth/github/callback")
    except SignInError as error:
        return _sign_in_failed(error.status)

    return redirect(safe_next(str(pending.get("next") or "")))


@blueprint.post("/auth/logout")
def logout():
    """Remove the current server-side session and clear its cookie."""
    user = current_user()
    if user is not None:
        _audit_identity_event("auth.github.logout", user, "POST", "/auth/logout")
    session_id = session.pop("sid", None)

    if session_id:
        session_store.delete("user", session_id)

    session.clear()

    return jsonify({"success": True})


@blueprint.post("/auth/github/sessions/revoke-all")
def revoke_all_sessions():
    """Revoke every server-side session for the authenticated GitHub subject."""
    user = current_user()
    session_id = session.get("sid")
    if user is None or not session_id:
        return jsonify({"success": False, "error": "Sign in before revoking sessions."}), 401

    _audit_identity_event(
        "auth.github.sessions.revoke_all",
        user,
        "POST",
        "/auth/github/sessions/revoke-all",
    )
    if user.user_id > 0:
        revoked = session_store.delete_user_sessions(user.user_id)
    else:
        # Legacy sessions without an immutable provider subject can only
        # revoke the current session; never guess identity from a login name.
        session_store.delete("user", session_id)
        revoked = 1
    session.clear()
    return jsonify({"success": True, "revoked_sessions": revoked})


@blueprint.get("/api/auth/me")
def me():
    """Return authentication status and the current profile summary."""
    user = current_user()

    return jsonify(
        {
            "success": True,
            "github_enabled": enabled(),
            "authenticated": user is not None,
            "user": (
                {
                    "login": user.login,
                    "name": user.name,
                    "avatar_url": user.avatar_url,
                    "repositories": len(user.repositories),
                }
                if user
                else None
            ),
        }
    )


def refresh_repositories(user: GitHubUser) -> None:
    """Refresh the user's repository permissions from GitHub."""
    user.repositories = fetch_repositories(user.token)

    session_id = session.get("sid")

    if session_id:
        session_store.put("user", session_id, _encode(user))


def _workflow_job_summary(job: dict[str, Any]) -> dict[str, Any]:
    steps = [
        {
            "name": str(step.get("name") or "Step"),
            "status": str(step.get("status") or "unknown"),
            "conclusion": step.get("conclusion"),
        }
        for step in job.get("steps") or []
    ]
    return {
        "name": str(job.get("name") or "Job"),
        "status": str(job.get("status") or "unknown"),
        "conclusion": job.get("conclusion"),
        "steps": steps,
    }


def _workflow_progress(jobs: list[dict[str, Any]]) -> dict[str, Any]:
    steps = [step for job in jobs for step in job["steps"]]
    completed = sum(step["status"] == "completed" for step in steps)
    failed = [
        f"{job['name']}: {step['name']}"
        for job in jobs
        for step in job["steps"]
        if step["conclusion"] in {"failure", "timed_out", "cancelled"}
    ]
    return {
        "completed_steps": completed,
        "total_steps": len(steps),
        "progress_percent": round(100 * completed / len(steps)) if steps else 0,
        "failed_steps": failed,
        "jobs": jobs,
    }


def _latest_workflow_run(user: GitHubUser, owner_repo: str, default_branch: str = "main") -> dict[str, Any] | None:
    path = f"/repos/{owner_repo}/actions/workflows/{settings.GITHUB_WORKFLOW}/runs"
    response = _api("GET", path, user.token, params={"branch": default_branch or "main", "per_page": 1})
    if response.status_code == 404:
        return None
    response.raise_for_status()
    runs = response.json().get("workflow_runs") or []
    return runs[0] if runs else None


def _workflow_run_jobs(user: GitHubUser, owner_repo: str, run_id: int) -> list[dict[str, Any]]:
    response = _api(
        "GET", f"/repos/{owner_repo}/actions/runs/{run_id}/jobs", user.token,
        params={"per_page": 100},
    )
    response.raise_for_status()
    return [_workflow_job_summary(job) for job in (response.json().get("jobs") or [])]


def _workflow_outcome(run: dict[str, Any]) -> str:
    status = str(run.get("status") or "unknown")
    conclusion = str(run.get("conclusion") or "")
    if status != "completed":
        return status
    return {
        "success": "completed",
        "failure": "failed",
        "timed_out": "failed",
        "cancelled": "cancelled",
    }.get(conclusion, "unsupported")


def _workflow_run_payload(run: dict[str, Any], jobs: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": int(run["id"]),
        "name": str(run.get("name") or "SecGuard"),
        "status": str(run.get("status") or "unknown"),
        "conclusion": run.get("conclusion"),
        "scan_outcome": _workflow_outcome(run),
        "event": str(run.get("event") or ""),
        "head_branch": str(run.get("head_branch") or ""),
        "head_sha": str(run.get("head_sha") or ""),
        "created_at": run.get("created_at"),
        "updated_at": run.get("updated_at"),
        "html_url": str(run.get("html_url") or ""),
        **_workflow_progress(jobs),
    }


def workflow_scan_status(user: GitHubUser, repository: dict[str, Any]) -> dict[str, Any] | None:
    """Return safe progress and failure summaries for the latest main-branch scan."""
    owner_repo = repository["name"]
    run = _latest_workflow_run(user, owner_repo, str(repository.get("default_branch") or "main"))
    if run is None:
        return None
    jobs = _workflow_run_jobs(user, owner_repo, int(run["id"]))
    return _workflow_run_payload(run, jobs)


def _check_runs_for_sha(user: GitHubUser, owner_repo: str, sha: str) -> list[dict[str, Any]]:
    response = _api(
        "GET", f"/repos/{owner_repo}/commits/{sha}/check-runs", user.token,
        params={"per_page": 100},
    )
    if response.status_code == 404:
        return []
    response.raise_for_status()
    return response.json().get("check_runs") or []


def _pr_workflow_runs_for_sha(user: GitHubUser, owner_repo: str, sha: str) -> list[dict[str, Any]]:
    response = _api(
        "GET", f"/repos/{owner_repo}/actions/workflows/secguard-pr.yml/runs", user.token,
        params={"head_sha": sha, "per_page": 10},
    )
    if response.status_code == 404:
        return []
    response.raise_for_status()
    return response.json().get("workflow_runs") or []


def _run_id_from_check(check: dict[str, Any]) -> int | None:
    parts = urlsplit(str(check.get("details_url") or "")).path.strip("/").split("/")
    try:
        return int(parts[parts.index("runs") + 1])
    except (ValueError, IndexError):
        return None


def required_check_status(
    user: GitHubUser,
    repository: dict[str, Any],
    sha: str,
) -> dict[str, Any]:
    """Inspect a commit's SecGuard PR gate without changing repository rulesets."""
    owner_repo = repository["name"]
    checks = _check_runs_for_sha(user, owner_repo, sha)
    matching = [
        item for item in checks
        if item.get("name") == REQUIRED_CHECK_NAME
        and (not (item.get("app") or {}).get("slug") or (item.get("app") or {}).get("slug") == "github-actions")
    ]
    if matching:
        latest = max(matching, key=lambda item: str(item.get("started_at") or item.get("created_at") or ""))
        run_id = _run_id_from_check(latest)
        jobs = _workflow_run_jobs(user, owner_repo, run_id) if run_id else []
        return diagnose_required_check(checks, [], jobs)
    workflow_runs = _pr_workflow_runs_for_sha(user, owner_repo, sha)
    return diagnose_required_check(checks, workflow_runs)


def dispatch_workflow(user: GitHubUser, repository: dict[str, Any]) -> requests.Response:
    """Request a workflow dispatch on the repository's default branch."""
    owner_repo = repository["name"]

    return _api(
        "POST",
        f"/repos/{owner_repo}/actions/workflows/{settings.GITHUB_WORKFLOW}/dispatches",
        user.token,
        json={"ref": repository["default_branch"]},
    )
