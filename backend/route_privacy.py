"""Administrative privacy deletion, legal-hold and register export APIs."""
from __future__ import annotations

import re

from flask import g, jsonify, request

from backend.route_audit import actor
from backend.security.auth import require_api_token
from backend.storage import privacy
from backend.storage.scans import application_exists

_SAFE_ID = re.compile(r"[A-Za-z0-9._-]{8,80}")


def _deletion_status(event: str) -> str:
    return {
        "completed": "completed",
        "partial": "partial",
        "blocked_by_legal_hold": "held",
        "started": "in_progress",
    }.get(event, "unknown")


def _deletion_failures(history: list[dict], latest: dict, status: str) -> tuple[list, list]:
    details = latest.get("details") or {}
    current = details.get("failures", []) if status == "partial" else []
    previous = [
        failure
        for item in history[:-1]
        if item["event"] == "partial"
        for failure in (item.get("details") or {}).get("failures", [])
    ]
    return current, previous


def _deletion_timeline(history: list[dict]) -> list[dict]:
    return [
        {"event": item["event"], "actor": item["actor"], "at": item["at"]}
        for item in history
    ]


def _deletion_status_payload(request_id: str, history: list[dict]) -> dict:
    latest = history[-1]
    status = _deletion_status(latest["event"])
    details = latest.get("details") or {}
    failures, previous_failures = _deletion_failures(history, latest, status)
    return {
        "success": status == "completed",
        "request_id": request_id,
        "application_id": latest["application_id"],
        "status": status,
        "failures": failures,
        "previous_failures": previous_failures,
        "hold_id": details.get("hold_id"),
        "removed": details.get("removed", []),
        "events": _deletion_timeline(history),
    }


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

    @app.get("/api/privacy/deletions/<request_id>")
    @require_api_token
    def get_deletion_status(request_id: str):
        """Return the latest durable outcome and timeline for one deletion request."""
        if not _SAFE_ID.fullmatch(request_id or ""):
            return jsonify({"success": False, "error": "Invalid deletion request ID."}), 400
        history = privacy.events(request_id)
        if not history:
            return jsonify({"success": False, "error": "Deletion request not found."}), 404
        g.audit_target = f"privacy-deletion:{request_id}"
        return jsonify(_deletion_status_payload(request_id, history)), 200

    @app.get("/api/privacy/deletions/export")
    @require_api_token
    def export_deletion_register():
        g.audit_target = "privacy-deletion-register"
        return jsonify({"success": True, "schema_version": 1, "events": privacy.events()})
