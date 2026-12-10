"""Portfolio objectives API."""

from __future__ import annotations

from flask import jsonify, request

from backend.portfolio.objectives import CATALOGUE, clean
from backend.security import github_auth
from backend.security.auth import request_is_authorized
from backend.storage import objectives as objective_store, portfolio_settings


def can_edit() -> bool:
    """Allow deployment credentials or any signed-in GitHub user to edit shared objectives."""
    if request_is_authorized():
        return True
    user = github_auth.current_user() if github_auth.enabled() else None
    return user is not None


def _signed_out():
    return github_auth.enabled() and github_auth.current_user() is None


def _payload():
    return {
        "success": True,
        "objectives": objective_store.load(),
        "catalogue": {name: {"label": label, "kind": kind, "min": low, "max": high} for name, (label, kind, low, high) in CATALOGUE.items()},
        "can_edit": can_edit(),
    }


def register_routes(app):
    @app.get("/api/objectives")
    def get_objectives():
        if not can_edit():
            return jsonify({"success": False, "error": "Sign in with GitHub to view portfolio objectives."}), 401
        return jsonify(_payload())

    @app.put("/api/objectives")
    def put_objectives():
        if not can_edit():
            return jsonify({"success": False, "error": "Sign in with GitHub to change portfolio objectives."}), 401
        objectives, problem = clean(request.get_json(silent=True))
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        previous = objective_store.load()
        objective_store.save(objectives)
        if previous != objectives:
            portfolio_settings.save("notification_objective_state", {})
        return jsonify(_payload())
