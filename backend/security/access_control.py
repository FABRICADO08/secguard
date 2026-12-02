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
    entry = _document()["users"].get(key) or {}
    return entry.get("role") == ADMIN


def role_for(login: str | None) -> str | None:
    if not login:
        return None
    key = _normalise_login(login)
    if is_administrator(key):
        return ADMIN
    entry = _document()["users"].get(key) or {}
    return USER if entry or key else None


def assigned_applications(login: str) -> set[str]:
    """Direct assignments plus applications granted through team membership."""
    key = _normalise_login(login)
    entry = _document()["users"].get(key) or {}
    direct = {str(value).strip().lower() for value in entry.get("applications", []) if str(value).strip()}
    return direct | granted(key, team_store.load())


def grant_application(login: str, application: str) -> None:
    key = _normalise_login(login)
    application_key_value = str(application or "").strip().lower()
    if not key or not application_key_value or is_administrator(key):
        return
    data = _document()
    entry = dict(data["users"].get(key) or {})
    entry["role"] = USER
    entry["applications"] = sorted(set(entry.get("applications") or []) | {application_key_value})
    data["users"][key] = entry
    portfolio_settings.save(DOCUMENT, data)


def revoke_application(login: str, application: str) -> None:
    key = _normalise_login(login)
    application_key_value = str(application or "").strip().lower()
    data = _document()
    entry = dict(data["users"].get(key) or {})
    entry["applications"] = sorted(set(entry.get("applications") or []) - {application_key_value})
    if entry:
        data["users"][key] = entry
        portfolio_settings.save(DOCUMENT, data)


def application_key(application: dict[str, Any]) -> str:
    repository = application.get("repository")
    if isinstance(repository, dict):
        nested = repository.get("repository")
        if isinstance(nested, dict):
            repository = nested.get("name") or repository.get("name")
        else:
            repository = nested or repository.get("name")
    if repository:
        return str(repository).strip().lower()
    target = str(application.get("target_url") or application.get("requested_url") or application.get("final_url") or application.get("url") or "").strip().rstrip("/")
    if target:
        return target.lower()
    return str(application.get("id") or "").strip().lower()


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


def save_users(users: list[dict[str, Any]]) -> None:
    """Replace the managed user/role/application assignments after validation."""
    clean_users: dict[str, dict[str, Any]] = {}
    for item in users:
        login = _normalise_login(item.get("login"))
        role = str(item.get("role") or "").strip()
        applications = item.get("applications", [])
        if not _LOGIN.fullmatch(login):
            raise ValueError("Enter a valid GitHub username for every user.")
        if login in clean_users:
            raise ValueError(f"GitHub user {login} appears more than once.")
        if role not in ROLES:
            raise ValueError(f"Role for {login} must be {ADMIN} or {USER}.")
        if not isinstance(applications, list) or len(applications) > 500:
            raise ValueError(f"Application assignments for {login} must be a list.")
        keys = sorted({str(value).strip().lower() for value in applications if str(value).strip()})
        if role == ADMIN:
            keys = []
        if login in settings.ADMINS and role != ADMIN:
            raise ValueError(f"{login} is configured as an administrator and cannot be demoted here.")
        clean_users[login] = {"role": role, "applications": keys}
    administrators = set(settings.ADMINS) | {
        login for login, entry in clean_users.items() if entry["role"] == ADMIN
    }
    if not administrators:
        raise ValueError("At least one SEC_Administrator must remain configured.")
    portfolio_settings.save(DOCUMENT, {"users": clean_users})
