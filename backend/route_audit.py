"""Filterable audit history and integrity-verifiable JSON/CSV exports."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import time
from datetime import UTC, datetime

from flask import Response, g, jsonify, request

from backend.config import observability, settings
from backend.security import github_auth
from backend.security.auth import presented_key, request_is_authorized
from backend.storage import audit

LOG = logging.getLogger(__name__)
AUDITED_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
AUDITED_PATHS = frozenset({
    "/auth/github/callback",
    "/api/audit",
    "/api/audit.json",
    "/api/audit.csv",
    "/api/privacy/deletions/export",
})
UNROUTED_PATH = "(no matching route)"
DEFAULT_LIMIT = 200
MAX_LIMIT = 5000
MAX_OFFSET = 1_000_000
SCHEMA = "secguard.audit.v1"
CSV_COLUMNS = (
    "time", "actor", "action", "target", "method", "path", "status",
    "outcome", "request_id", "metadata",
)
_ACTIONS = {
    "remove_application": "application.delete",
    "prune_scans": "retention.prune",
    "discover": "scan.url.execute",
    "ingest_repository_scan": "scan.repository.ingest",
    "register_repository_application": "application.repository.register",
    "unregister_repository_application": "application.repository.unregister",
    "trigger_repository_scan": "scan.repository.execute",
    "rename_repository_application": "application.rename",
    "sync_all_tickets": "integration.tickets.sync",
    "open_finding_ticket": "integration.ticket.create",
    "sync_application_tickets": "integration.application_tickets.sync",
    "github_issue_webhook": "integration.github_webhook.receive",
    "update_finding_workflow": "finding.workflow.update",
    "put_objectives": "policy.objectives.update",
    "create_objective_record": "policy.objective.create",
    "edit_objective_record": "policy.objective.update",
    "retire_objective_record": "policy.objective.retire",
    "evaluate_objective_gate": "policy.objective.gate.evaluate",
    "put_teams": "portfolio.teams.update",
    "create_api_key": "integration.api_key.create",
    "revoke_api_key": "integration.api_key.revoke",
    "audit_log_csv": "audit.export.csv",
    "audit_log_json": "audit.export.json",
    "audit_log": "audit.search",
    "create_legal_hold": "privacy.legal_hold.create",
    "release_legal_hold": "privacy.legal_hold.release",
    "export_deletion_register": "privacy.deletion_register.export",
}


def actor() -> str:
    user = github_auth.current_user() if github_auth.enabled() else None
    if user is not None:
        return f"github:{user.login}"
    key = presented_key()
    if key is not None:
        return f"api-key:{key['id']}"
    if request_is_authorized():
        return "api-token" if settings.API_TOKEN else "local"
    return "anonymous"


def _time(at: float) -> str:
    return datetime.fromtimestamp(at, tz=UTC).isoformat(timespec="seconds")


def _action() -> str:
    endpoint = request.endpoint or "unmatched"
    if endpoint in _ACTIONS:
        return _ACTIONS[endpoint]
    if request.path == "/auth/github/callback":
        return "authentication.github.callback"
    if endpoint in {"scan", "scan_repository", "start_scan"}:
        return "scan.execute"
    return f"{endpoint.replace('_', '.')}.{request.method.lower()}"


def _target_override() -> str:
    override = getattr(g, "audit_target", "")
    return str(override) if override else ""


def _target_from_route(values: dict) -> str:
    if values.get("application_id") and values.get("finding_id"):
        return f"finding:{values['application_id']}:{values['finding_id']}"
    for key in ("application_id", "finding_id", "key_id", "repository"):
        if values.get(key):
            return f"{key.removesuffix('_id')}:{values[key]}"
    if values.get("owner") and values.get("name"):
        return f"repository:{values['owner']}/{values['name']}"
    return ""


def _target() -> str:
    override = _target_override()
    route_target = _target_from_route(request.view_args or {})
    if override or route_target:
        return override or route_target
    if request.path.startswith("/api/audit"):
        return "audit-log"
    return request.endpoint or "unmatched-route"


_AUDIT_SCALAR_FIELDS = (
    "status", "owner", "due_date", "scope", "application_id", "system_key",
    "scopes", "expires_at", "business_unit",
)


def _safe_list(values: object) -> list[str]:
    if not isinstance(values, list):
        return []
    return sorted({str(item)[:100] for item in values if isinstance(item, str)})[:100]


def _safe_phase(values: object) -> dict:
    if not isinstance(values, dict):
        return {}
    result = {
        key: str(values[key])[:128]
        for key in _AUDIT_SCALAR_FIELDS
        if values.get(key) is not None and not isinstance(values[key], (list, dict))
    }
    for key in ("applications", "members"):
        if isinstance(values.get(key), list):
            result[key] = _safe_list(values[key])
    return result


def _safe_team_phase(values: object) -> dict:
    if not isinstance(values, dict):
        return {}
    result = {}
    for key in ("owner", "business_unit"):
        if key in values:
            result[key] = str(values.get(key) or "")[:128]
    for key in ("applications", "members"):
        if isinstance(values.get(key), list):
            result[key] = _safe_list(values[key])
    return result


def _safe_team_changes(changes: object) -> list[dict]:
    if not isinstance(changes, list):
        return []
    result = []
    for item in changes[:200]:
        if not isinstance(item, dict):
            continue
        entry = {"team_id": str(item.get("team_id") or "")[:100]}
        for phase in ("before", "after"):
            if isinstance(item.get(phase), dict):
                entry[phase] = _safe_team_phase(item[phase])
        result.append(entry)
    return result


def _safe_metadata() -> dict:
    metadata = {"endpoint": request.endpoint or "unmatched"}
    changes = getattr(g, "audit_metadata", {})
    if not isinstance(changes, dict):
        return metadata
    safe = {
        phase: _safe_phase(changes.get(phase))
        for phase in ("before", "after")
        if isinstance(changes.get(phase), dict)
    }
    if safe:
        metadata["changes"] = safe
    teams = _safe_team_changes(changes.get("teams"))
    if teams:
        metadata["teams"] = teams
    return metadata


def record_request(response):
    """Audit state changes and audit exports without recording request bodies or secrets."""
    if request.method not in AUDITED_METHODS and request.path not in AUDITED_PATHS:
        return response
    try:
        status = int(response.status_code)
        outcome = "denied" if status in (401, 403) else "failure" if status >= 400 else "success"
        audit.record({
            "at": time.time(),
            "actor": actor(),
            "action": _action(),
            "target": _target(),
            "method": request.method,
            "path": request.path if request.url_rule is not None else UNROUTED_PATH,
            "status": status,
            "outcome": outcome,
            "request_id": observability.current_request_id(),
            # Deliberately omit request bodies, query strings, credentials and finding evidence.
            "metadata": _safe_metadata(),
        })
    except Exception as error:  # noqa: BLE001 - do not hide the action's response
        LOG.error("Could not write audit entry (%s)", type(error).__name__)
    return response


def _forbidden():
    return jsonify({"success": False, "error": "Only SecGuard administrators can read the audit log."}), 403


def _limit() -> int:
    try:
        value = int(request.args.get("limit", DEFAULT_LIMIT))
    except (TypeError, ValueError):
        value = DEFAULT_LIMIT
    return max(1, min(value, MAX_LIMIT))


def _offset() -> int:
    try:
        value = int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        value = 0
    return max(0, min(value, MAX_OFFSET))


def _timestamp(name: str) -> float | None:
    value = request.args.get(name)
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _filters() -> dict:
    try:
        from_at, to_at = _timestamp("from"), _timestamp("to")
    except ValueError as error:
        raise ValueError("Time filters must be ISO-8601 timestamps.") from error
    if from_at is not None and to_at is not None and from_at > to_at:
        raise ValueError("The from timestamp must be earlier than the to timestamp.")
    return {
        "from_at": from_at,
        "to_at": to_at,
        "actor": request.args.get("actor", "").strip(),
        "action": request.args.get("action", "").strip(),
        "target": request.args.get("target", "").strip(),
        "outcome": request.args.get("outcome", "").strip(),
    }


def _integrity(entries: list[dict]) -> str:
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _page():
    filters = _filters()
    limit, offset = _limit(), _offset()
    entries, total = audit.search(filters, limit, offset)
    rendered = [{**entry, "time": _time(entry["at"])} for entry in entries]
    generated_at = datetime.now(UTC).isoformat(timespec="seconds")
    digest = _integrity(rendered)
    return {
        "schema": SCHEMA,
        "generated_at": generated_at,
        "filters": {key: value for key, value in filters.items() if value not in (None, "")},
        "page": {"limit": limit, "offset": offset, "returned": len(rendered), "total": total},
        "integrity": {"algorithm": "SHA-256", "digest": digest},
        "entries": rendered,
    }


def _cell(value) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    return "'" + text if text.lstrip(" \\t\\r\\n")[:1] in ("=", "+", "-", "@") else text


def _csv_response(payload: dict) -> Response:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(CSV_COLUMNS)
    for entry in payload["entries"]:
        writer.writerow([_cell(entry.get(column, "")) for column in CSV_COLUMNS])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=secguard-audit.csv",
            "X-SecGuard-Audit-Schema": SCHEMA,
            "X-SecGuard-Audit-SHA256": payload["integrity"]["digest"],
            "X-SecGuard-Audit-Generated-At": payload["generated_at"],
            "X-SecGuard-Audit-Total": str(payload["page"]["total"]),
        },
    )


def _page_or_error():
    try:
        return _page(), None
    except ValueError:
        return None, "Invalid time filter. Use ISO-8601 timestamps with from earlier than to."


def register_routes(app):
    app.after_request(record_request)

    @app.get("/api/audit")
    def audit_log():
        if not request_is_authorized():
            return _forbidden()
        payload, error = _page_or_error()
        if error:
            return jsonify({"success": False, "error": error}), 400
        return jsonify({"success": True, **payload})

    @app.get("/api/audit.json")
    def audit_log_json():
        if not request_is_authorized():
            return _forbidden()
        payload, error = _page_or_error()
        if error:
            return jsonify({"success": False, "error": error}), 400
        return jsonify({"success": True, **payload})

    @app.get("/api/audit.csv")
    def audit_log_csv():
        if not request_is_authorized():
            return _forbidden()
        payload, error = _page_or_error()
        if error:
            return jsonify({"success": False, "error": error}), 400
        return _csv_response(payload)
