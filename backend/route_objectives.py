"""Portfolio objective settings, governed objective records and PR gate API."""

from __future__ import annotations

from statistics import fmean

from flask import g, jsonify, request

from backend.portfolio.applications import latest_repository_scans
from backend.portfolio.objectives import CATALOGUE, clean
from backend.portfolio.objective_records import (
    MAX_AGE_DAYS,
    create as create_record,
    evaluate_record,
    gate_evaluation,
    retire as retire_record,
    update as update_record,
)
from backend.security import github_auth
from backend.security.auth import SCAN, request_is_authorized
from backend.storage import (
    objective_records as record_store,
    objectives as objective_store,
    portfolio_settings,
)
from backend.storage.scans import list_applications
from backend.route_audit import actor as audit_actor

MAX_RECORDS = 500


def can_edit() -> bool:
    """Keep the current shared signed-in-user access model; do not introduce roles here."""
    if request_is_authorized():
        return True
    user = github_auth.current_user() if github_auth.enabled() else None
    return user is not None


def _visible_applications() -> list[dict]:
    return github_auth.visible(list_applications())


def _portfolio_measurement(applications: list[dict]) -> dict | None:
    """Aggregate every visible system; any incomplete or missing timestamp fails closed."""
    if not applications:
        return None
    complete = []
    timestamps = []
    for item in applications:
        scan = item.get("scan") if isinstance(item.get("scan"), dict) else {}
        status = str(scan.get("status") or item.get("status") or "").lower()
        if status in {"complete", "completed", "analyzed", "analysed"}:
            complete.append(item)
        timestamp = str(item.get("updated_at") or "")
        if timestamp:
            timestamps.append(timestamp)
    severity_names = ("critical", "high", "medium", "low", "informational")
    count_rows = [item.get("severity_counts") for item in complete]
    counts = None
    if all(isinstance(row, dict) and all(name in row for name in severity_names) for row in count_rows):
        counts = {name: sum(int(row.get(name) or 0) for row in count_rows) for name in severity_names}
    ratings, health_scores = [], []
    for item in complete:
        rating = item.get("maintainability")
        if isinstance(rating, dict):
            rating = rating.get("rating")
        if isinstance(rating, (int, float)) and not isinstance(rating, bool):
            ratings.append(float(rating))
        health = item.get("health") or {}
        overall = health.get("overall") or {}
        score = overall.get("score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            health_scores.append(float(score))
    is_complete = len(complete) == len(applications) and len(timestamps) == len(applications)
    oldest = min(timestamps) if len(timestamps) == len(applications) else ""
    status = "completed" if is_complete else "partial"
    return {
        "id": "portfolio",
        "status": status,
        "updated_at": oldest,
        "scan": {"status": status},
        "severity_counts": counts,
        "maintainability": fmean(ratings) if len(ratings) == len(complete) and ratings else None,
        "health": {"overall": {"score": fmean(health_scores) if len(health_scores) == len(complete) and health_scores else None}},
        "systems_total": len(applications),
        "systems_measured": len(complete),
    }


def _records_payload() -> dict:
    applications = _visible_applications()
    by_id = {str(item.get("id") or ""): item for item in applications}
    portfolio = _portfolio_measurement(applications)
    records = []
    for item in record_store.load():
        if item.get("scope") == "system" and item.get("application_id") not in by_id:
            continue
        source = portfolio if item.get("scope") == "portfolio" else by_id.get(item.get("application_id"))
        progress = evaluate_record(item, source)
        system_name = ""
        if item.get("scope") == "system":
            system = by_id.get(item.get("application_id")) or {}
            system_name = str(system.get("name") or system.get("url") or item.get("application_id"))
        records.append({**item, "system_name": system_name, "progress": progress})
    options = [
        {
            "id": str(item.get("id") or ""),
            "name": str(item.get("name") or item.get("url") or item.get("id") or "System"),
            "platform": str(item.get("platform") or "Unknown"),
            "scan_status": str((item.get("scan") or {}).get("status") or item.get("status") or "unknown"),
            "updated_at": item.get("updated_at"),
        }
        for item in applications
    ]
    return {
        "success": True,
        "records": sorted(records, key=lambda item: (item.get("status") == "retired", item.get("name", "").lower())),
        "applications": options,
        "catalogue": {name: {"label": label, "kind": kind, "min": low, "max": high} for name, (label, kind, low, high) in CATALOGUE.items()},
        "measurement_window_days": MAX_AGE_DAYS,
        "can_edit": can_edit(),
        "aggregation": {
            "portfolio_counts": "sum of latest complete scans",
            "portfolio_scores": "arithmetic mean across systems with a measured score",
            "portfolio_freshness": "all visible systems must have a complete scan within the measurement window",
        },
    }


def _audit_change(target: str, before: dict | None, after: dict) -> None:
    g.audit_target = target
    fields = ("status", "owner", "due_date", "scope", "application_id")
    g.audit_metadata = {
        "before": {key: before.get(key) for key in fields if before and before.get(key) is not None},
        "after": {key: after.get(key) for key in fields if after.get(key) is not None},
    }


def _allowed_application_ids() -> set[str]:
    return {str(item.get("id") or "") for item in _visible_applications() if item.get("id")}


def _signed_out():
    """Preserve the shared authentication helper imported by existing route tests."""
    return github_auth.enabled() and github_auth.current_user() is None


def _not_allowed():
    return jsonify({"success": False, "error": "Sign in with GitHub or provide deployment credentials to manage objectives."}), 401


def register_routes(app):
    @app.get("/api/objectives")
    def get_objectives():
        if not can_edit():
            return jsonify({"success": False, "error": "Sign in with GitHub to view portfolio objectives."}), 401
        return jsonify({
            "success": True,
            "objectives": objective_store.load(),
            "catalogue": {name: {"label": label, "kind": kind, "min": low, "max": high} for name, (label, kind, low, high) in CATALOGUE.items()},
            "can_edit": can_edit(),
        })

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
        return jsonify({
            "success": True,
            "objectives": objective_store.load(),
            "catalogue": {name: {"label": label, "kind": kind, "min": low, "max": high} for name, (label, kind, low, high) in CATALOGUE.items()},
            "can_edit": can_edit(),
        })

    @app.get("/api/objective-records")
    def get_objective_records():
        if not can_edit():
            return _not_allowed()
        return jsonify(_records_payload())

    @app.post("/api/objective-records")
    def create_objective_record():
        if not can_edit():
            return _not_allowed()
        records = record_store.load()
        if len(records) >= MAX_RECORDS:
            return jsonify({"success": False, "error": f"A maximum of {MAX_RECORDS} objective records is supported."}), 409
        record, problem = create_record(request.get_json(silent=True), _allowed_application_ids(), audit_actor())
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        records.append(record)
        record_store.save(records)
        _audit_change(f"objective:{record['id']}", None, record)
        return jsonify(_records_payload()), 201

    @app.patch("/api/objective-records/<objective_id>")
    def edit_objective_record(objective_id: str):
        if not can_edit():
            return _not_allowed()
        records = record_store.load()
        index = next((i for i, item in enumerate(records) if item.get("id") == objective_id), None)
        if index is None:
            return jsonify({"success": False, "error": "Objective not found."}), 404
        before = records[index]
        if before.get("scope") == "system" and before.get("application_id") not in _allowed_application_ids():
            return jsonify({"success": False, "error": "Objective not found."}), 404
        if before.get("status") == "retired":
            return jsonify({"success": False, "error": "Retired objectives cannot be edited."}), 409
        updated, problem = update_record(before, request.get_json(silent=True), _allowed_application_ids(), audit_actor())
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        records[index] = updated
        record_store.save(records)
        _audit_change(f"objective:{objective_id}", before, updated)
        return jsonify(_records_payload())

    @app.post("/api/objective-records/<objective_id>/retire")
    def retire_objective_record(objective_id: str):
        if not can_edit():
            return _not_allowed()
        records = record_store.load()
        index = next((i for i, item in enumerate(records) if item.get("id") == objective_id), None)
        if index is None:
            return jsonify({"success": False, "error": "Objective not found."}), 404
        before = records[index]
        if before.get("scope") == "system" and before.get("application_id") not in _allowed_application_ids():
            return jsonify({"success": False, "error": "Objective not found."}), 404
        if before.get("status") == "retired":
            return jsonify(_records_payload())
        records[index] = retire_record(before, audit_actor())
        record_store.save(records)
        _audit_change(f"objective:{objective_id}", before, records[index])
        return jsonify(_records_payload())

    @app.post("/api/objective-gates/evaluate")
    def evaluate_objective_gate():
        if not request_is_authorized(SCAN):
            return jsonify({"success": False, "error": "A scan-scoped API key or deployment credential is required."}), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "Send a JSON object containing repository, head, base and generated_at."}), 400
        repository = str(payload.get("repository") or "").strip().lower()
        registered = latest_repository_scans().get(repository)
        head, base = payload.get("head"), payload.get("base")
        if not isinstance(head, dict) or not isinstance(base, dict):
            return jsonify({"success": False, "error": "Head and base reports must be JSON objects."}), 400
        result = gate_evaluation(
            record_store.load(),
            {
                **payload,
                "repository": repository,
                "application_id": str((registered or {}).get("id") or ""),
                "head": head,
                "base": base,
            },
        )
        g.audit_target = f"repository:{repository}"
        g.audit_metadata = {"after": {"status": result.get("code", "unknown")}}
        return jsonify({"success": True, **result}), 200 if result["passed"] else 409
