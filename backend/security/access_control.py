"""Role-based application access control for SecGuard."""

from __future__ import annotations

import re
from typing import Any

from backend.config import settings
from backend.portfolio.teams import granted
from backend.storage import portfolio_settings, teams as team_store

DOCUMENT = "access_control"
ADMIN = "SEC_Administrator"
USER = "SEC_User"
ROLES = frozenset({ADMIN, USER})
_LOGIN = re.compile(r"^[A-Za-z0-9-]{1,39}$")


def _document() -> dict[str, Any]:
    data = portfolio_settings.load(DOCUMENT)
    users = data.get("users")
    return {"users": users if isinstance(users, dict) else {}}


def _normalise_login(login: str) -> str:
    return str(login or "").strip().lower()


def is_administrator(login: str) -> bool:
    key = _normalise_login(login)
    if not key:
        return False
    if key in settings.ADMINS:
        return True
    return (_document()["users"].get(key) or {}).get("role") == ADMIN


def role_for(login: str | None) -> str | None:
    if not login:
        return None
    return ADMIN if is_administrator(login) else USER


def assigned_applications(login: str) -> set[str]:
    """Direct assignments plus applications granted through team membership."""
    key = _normalise_login(login)
    entry = _document()["users"].get(key) or {}
    direct = {
        str(value).strip().lower()
        for value in entry.get("applications", [])
        if str(value).strip()
    }
    return direct | granted(key, team_store.load())


def team_applications(login: str) -> set[str]:
    """Applications granted by the user's team memberships."""
    return granted(_normalise_login(login), team_store.load())


def grant_application(login: str, application: str) -> None:
    key = _normalise_login(login)
    app_key = str(application or "").strip().lower()
    if not key or not app_key or is_administrator(key):
        return
    data = _document()
    entry = dict(data["users"].get(key) or {})
    entry["role"] = USER
    entry["applications"] = sorted(set(entry.get("applications") or []) | {app_key})
    data["users"][key] = entry
    portfolio_settings.save(DOCUMENT, data)


def revoke_application(login: str, application: str) -> None:
    key = _normalise_login(login)
    app_key = str(application or "").strip().lower()
    data = _document()
    entry = dict(data["users"].get(key) or {})
    entry["applications"] = sorted(set(entry.get("applications") or []) - {app_key})
    if entry:
        data["users"][key] = entry
        portfolio_settings.save(DOCUMENT, data)


def _repository_name(value: Any) -> str:
    if not isinstance(value, dict):
        return str(value or "")
    nested = value.get("repository")
    if isinstance(nested, dict):
        return str(nested.get("name") or value.get("name") or "")
    return str(nested or value.get("name") or "")


def _application_url(application: dict[str, Any]) -> str:
    for field in ("target_url", "requested_url", "final_url", "url"):
        value = str(application.get(field) or "").strip().rstrip("/")
        if value:
            return value.lower()
    return ""


def application_key(application: dict[str, Any]) -> str:
    """Return a stable membership key across stored records and API summaries."""
    repository = _repository_name(application.get("repository")).strip().lower()
    return repository or _application_url(application) or str(application.get("id") or "").strip().lower()


def can_access(login: str | None, application: dict[str, Any]) -> bool:
    if not login:
        return False
    if is_administrator(login):
        return True
    key = application_key(application)
    return bool(key and key in assigned_applications(login))


def can_access_key(login: str | None, key: str) -> bool:
    if not login:
        return False
    return is_administrator(login) or str(key or "").strip().lower() in assigned_applications(login)


def visible_applications(login: str | None, applications: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not login:
        return []
    if is_administrator(login):
        return applications
    allowed = assigned_applications(login)
    return [item for item in applications if application_key(item) in allowed]


def _clean_user(item: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    login = _normalise_login(item.get("login"))
    role = str(item.get("role") or "").strip()
    applications = item.get("applications", [])
    if not _LOGIN.fullmatch(login):
        raise ValueError("Enter a valid GitHub username for every user.")
    if role not in ROLES:
        raise ValueError(f"Role for {login} must be {ADMIN} or {USER}.")
    if not isinstance(applications, list) or len(applications) > 500:
        raise ValueError(f"Application assignments for {login} must be a list.")
    keys = sorted({
        str(value).strip().lower()
        for value in applications
        if str(value).strip()
    })
    return login, {"role": role, "applications": [] if role == ADMIN else keys}


def _validate_administrator_set(users: dict[str, dict[str, Any]]) -> None:
    for login in settings.ADMINS:
        if users.get(login, {}).get("role", ADMIN) != ADMIN:
            raise ValueError(f"{login} is configured as an administrator and cannot be demoted.")
    administrators = set(settings.ADMINS) | {
        login for login, entry in users.items() if entry["role"] == ADMIN
    }
    if not administrators:
        raise ValueError("At least one SEC_Administrator must remain configured.")


def save_users(users: list[dict[str, Any]]) -> None:
    """Replace the managed user/role/application assignments after validation."""
    clean_users: dict[str, dict[str, Any]] = {}
    for item in users:
        login, entry = _clean_user(item)
        if login in clean_users:
            raise ValueError(f"GitHub user {login} appears more than once.")
        clean_users[login] = entry
    _validate_administrator_set(clean_users)
    portfolio_settings.save(DOCUMENT, {"users": clean_users})
