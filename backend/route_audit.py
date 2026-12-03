"""Structured audit trail and filtered JSON/CSV export."""
from __future__ import annotations

import csv
import io
import logging
import time
from datetime import datetime
from datetime import UTC, datetime

from flask import Response, jsonify, request

from backend.config import observability, settings
from backend.security import github_auth
from backend.security.auth import presented_key, request_is_authorized
from backend.storage import audit

LOG = logging.getLogger(__name__)
AUDITED_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
AUDITED_PATHS = frozenset({"/auth/github/callback"})
UNROUTED_PATH = "(no matching route)"
DEFAULT_LIMIT = 200
MAX_LIMIT = 5000
FILTERS = ("actor", "action", "target", "outcome", "since", "until")
CSV_COLUMNS = ("time", "actor", "action", "target", "outcome", "correlation_id", "method", "path", "status")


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


def _limit() -> int:
    try:
        value = int(request.args.get("limit", DEFAULT_LIMIT))
    except ValueError:
        value = DEFAULT_LIMIT
    return max(1, min(value, MAX_LIMIT))


def _filters() -> dict[str, str]:
    filters = {}
    for key in FILTERS:
        value = request.args.get(key)
        if not value:
            continue
        if key in {"since", "until"}:
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
                filters[key] = str(parsed.timestamp())
            except ValueError:
                continue
        else:
            filters[key] = value[:128]
    return filters


def _cell(value) -> str:
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def record_request(response):
    if request.method not in AUDITED_METHODS and request.path not in AUDITED_PATHS:
        return response
    try:
        path = request.path if request.url_rule is not None else UNROUTED_PATH
        outcome = "success" if response.status_code < 400 else ("denied" if response.status_code in (401, 403) else "failure")
        audit.record({
            "at": time.time(),
            "actor": actor(),
            "action": request.endpoint or request.method.lower(),
            "target": path,
            "outcome": outcome,
            "correlation_id": observability.current_request_id(),
            "method": request.method,
            "path": path,
            "status": response.status_code,
            # Client address is intentionally excluded from the new event schema.
            "address": "",
        })
    except Exception as error:  # noqa: BLE001
        LOG.error("Could not write audit entry (%s)", type(error).__name__)
    return response


def _forbidden():
    return jsonify({"success": False, "error": "Only SecGuard administrators can read the audit log."}), 403


def _offset() -> int:
    try:
        return max(0, min(int(request.args.get("offset", 0)), 1000000))
    except ValueError:
        return 0


def _entries():
    return [{**entry, "time": _time(entry["at"])} for entry in audit.recent(_limit(), _filters(), _offset())]


def register_routes(app):
    app.after_request(record_request)

    @app.get("/api/audit")
    def audit_log():
        if not request_is_authorized():
            return _forbidden()
        return jsonify({"success": True, "schema_version": 2, "entries": _entries()})

    @app.get("/api/audit.csv")
    def audit_log_csv():
        if not request_is_authorized():
            return _forbidden()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(CSV_COLUMNS)
        for row in _entries():
            writer.writerow([_cell(row[column]) for column in CSV_COLUMNS])
        content = output.getvalue()
        import hashlib
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        response = Response(content, mimetype="text/csv", headers={
            "Content-Disposition": "attachment; filename=secguard-audit.csv",
            "X-SecGuard-Audit-Schema": "2",
            "X-SecGuard-Audit-SHA256": digest,
        })
        # Record the export after the payload is generated; export itself is auditable.
        audit.record({
            "at": time.time(), "actor": actor(), "action": "audit.export",
            "target": "/api/audit.csv", "outcome": "success",
            "correlation_id": observability.current_request_id(),
            "method": "GET", "path": "/api/audit.csv", "status": 200, "address": "",
        })
        return response
