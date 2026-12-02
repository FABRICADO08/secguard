"""Administrator APIs for SecGuard user roles and application membership."""

from __future__ import annotations

from flask import jsonify, request

from backend.security import access_control, github_auth
from backend.storage import portfolio_settings
from backend.storage.scans import list_applications


def _is_admin() -> bool:
    user = github_auth.current_user() if github_auth.enabled() else None
    return bool(user and access_control.is_administrator(user.login))


def _application_options() -> list[dict]:
    options = []
    for application in list_applications():
        key = access_control.application_key(application)
        if not key:
            continue
        options.append({
            "key": key,
            "id": application.get("id"),
            "name": application.get("name") or key,
            "platform": application.get("platform") or "Application",
            "updated_at": application.get("updated_at"),
        })
    unique = {item["key"]: item for item in options}
    return sorted(unique.values(), key=lambda item: item["name"].lower())


def _users() -> list[dict]:
    stored = portfolio_settings.load(access_control.DOCUMENT).get("users") or {}
    entries = dict(stored)
    for login in access_control.settings.ADMINS:
        entries.setdefault(login, {"role": access_control.ADMIN, "applications": []})
    return [
        {
            "login": login,
            "role": value.get("role", access_control.USER),
            "applications": value.get("applications", []),
            "team_applications": sorted(access_control.team_applications(login)),
            "protected": login in access_control.settings.ADMINS,
        }
        for login, value in sorted(entries.items())
    ]


def _access_payload_problem(entries, known: set[str]) -> str:
    if not isinstance(entries, list) or len(entries) > 500:
        return "Submit a valid list of up to 500 users."
    for entry in entries:
        if not isinstance(entry, dict):
            return "Each user entry must be an object."
        assigned = entry.get("applications", [])
        if not isinstance(assigned, list):
            return "Application assignments must be a list."
        if any(str(key).strip().lower() not in known for key in assigned):
            return f"One or more application assignments for {entry.get('login', 'user')} do not exist."
    return ""


def register_routes(app):
    @app.get("/api/admin/access-control")
    def get_access_control():
        if not _is_admin():
            return jsonify({"success": False, "error": "Only SEC_Administrator can manage users and roles."}), 403
        return jsonify({
            "success": True,
            "roles": [
                {"id": access_control.ADMIN, "name": "Administrator", "description": "Full access to every application, scan, finding, report and platform setting."},
                {"id": access_control.USER, "name": "User", "description": "Read and work only with applications explicitly assigned to this account."},
            ],
            "users": _users(),
            "applications": _application_options(),
        })

    @app.put("/api/admin/access-control")
    def save_access_control():
        if not _is_admin():
            return jsonify({"success": False, "error": "Only SEC_Administrator can manage users and roles."}), 403
        payload = request.get_json(silent=True) or {}
        entries = payload.get("users")
        problem = _access_payload_problem(entries, {item["key"] for item in _application_options()})
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        try:
            access_control.save_users(entries)
        except ValueError as error:
            return jsonify({"success": False, "error": "Invalid access configuration. Check usernames, roles, and application assignments."}), 400
        return jsonify({"success": True, "users": _users()})
