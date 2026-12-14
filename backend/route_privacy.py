"""Administrative privacy deletion, legal-hold and register export APIs."""
from __future__ import annotations

import re

from flask import g, jsonify, request

from backend.route_audit import actor
from backend.security.auth import require_api_token
from backend.storage import privacy
from backend.storage.scans import application_exists

_SAFE_ID = re.compile(r"[A-Za-z0-9._-]{8,80}")


def _validated_hold(payload: dict) -> tuple[str, str, str, str]:
    if not isinstance(payload, dict):
        return "", "", "", "The legal-hold request body must be a JSON object."
    hold_id = str(payload.get("hold_id") or "")
    application_id = str(payload.get("application_id") or "")
    reason = str(payload.get("reason") or "").strip()
    if not _SAFE_ID.fullmatch(hold_id) or not application_id or not reason or len(reason) > 500:
        return "", "", "", "Provide a safe hold_id, application_id and reason (max 500 characters)."
    return hold_id, application_id, reason, ""


def _persist_hold(hold_id: str, application_id: str, reason: str) -> bool:
    try:
        privacy.create_hold(hold_id, application_id, reason, actor())
    except ValueError:
        return False
    return True


def register_routes(app):
    @app.post("/api/privacy/legal-holds")
    @require_api_token
    def create_legal_hold():
        hold_id, application_id, reason, problem = _validated_hold(request.get_json(silent=True) or {})
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        if not application_exists(application_id):
            return jsonify({"success": False, "error": "Application not found."}), 404
        g.audit_target = f"application:{application_id}"
        if not _persist_hold(hold_id, application_id, reason):
            return jsonify({"success": False, "error": "Legal hold could not be created; verify the hold ID is unique."}), 409
        return jsonify({"success": True, "hold_id": hold_id, "application_id": application_id}), 201

    @app.delete("/api/privacy/legal-holds/<hold_id>")
    @require_api_token
    def release_legal_hold(hold_id: str):
        g.audit_target = f"legal-hold:{hold_id}"
        if not privacy.release_hold(hold_id, actor()):
            return jsonify({"success": False, "error": "Active legal hold not found."}), 404
        return jsonify({"success": True, "hold_id": hold_id, "released": True})

    @app.get("/api/privacy/deletions/export")
    @require_api_token
    def export_deletion_register():
        g.audit_target = "privacy-deletion-register"
        return jsonify({"success": True, "schema_version": 1, "events": privacy.events()})
