"""Portfolio objective settings, governed objective records and PR gate API."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import re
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

log = logging.getLogger(__name__)

MAX_RECORDS = 500


def can_edit() -> bool:
    """Keep the current shared signed-in-user access model; do not introduce roles here."""
    if request_is_authorized():
        return True
    user = github_auth.current_user() if github_auth.enabled() else None
    return user is not None


def _system_key(application: dict) -> str:
    repository = github_auth.repository_name(application).strip().lower()
    if repository:
        return f"repository:{repository}"
    platform = str(application.get("platform") or "unknown").strip().lower()
    stable = (
        application.get("external_id")
        or application.get("model_id")
        or application.get("source_id")
        or application.get("name")
        or application.get("id")
        or "unknown"
    )
    identity = re.sub(r"[^a-z0-9._:-]+", "-", str(stable).lower()).strip("-")
    return f"{platform}:{identity}"


def _visible_applications() -> list[dict]:
    return github_auth.visible(list_applications())


def _latest_systems(applications: list[dict]) -> list[dict]:
    latest = {}
    for item in applications:
        key = _system_key(item)
        current = latest.get(key)
        timestamp = str(item.get("updated_at") or item.get("created_at") or "")
        previous = str((current or {}).get("updated_at") or (current or {}).get("created_at") or "")
        if current is None or timestamp >= previous:
            latest[key] = item
    return list(latest.values())


def _scan_datetime(application: dict) -> datetime | None:
    value = application.get("updated_at") or application.get("created_at")
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def _complete_portfolio_scans(applications: list[dict]) -> tuple[list[dict], list[str]]:
    complete, timestamps = [], []
    for item in applications:
        scan = item.get("scan") if isinstance(item.get("scan"), dict) else {}
        status = str(scan.get("status") or item.get("status") or "").lower()
        if status in {"complete", "completed", "analyzed", "analysed"}:
            complete.append(item)
        timestamp = str(item.get("updated_at") or item.get("created_at") or "")
        if timestamp:
            timestamps.append(timestamp)
    return complete, timestamps


def _portfolio_severity_counts(complete: list[dict]) -> dict | None:
    names = ("critical", "high", "medium", "low", "informational")
    rows = [item.get("severity_counts") for item in complete]
    if not all(isinstance(row, dict) and all(name in row for name in names) for row in rows):
        return None
    return {name: sum(int(row.get(name) or 0) for row in rows) for name in names}


def _maintainability_score(item: dict) -> float | None:
    value = item.get("maintainability")
    value = value.get("rating") if isinstance(value, dict) else value
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _health_score(item: dict) -> float | None:
    value = ((item.get("health") or {}).get("overall") or {}).get("score")
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _portfolio_scores(complete: list[dict], expected: int) -> tuple[float | None, float | None]:
    ratings = [value for item in complete if (value := _maintainability_score(item)) is not None]
    health_scores = [value for item in complete if (value := _health_score(item)) is not None]
    maintainability = fmean(ratings) if len(ratings) == expected and ratings else None
    health = fmean(health_scores) if len(health_scores) == expected and health_scores else None
    return maintainability, health

def _portfolio_measurement(applications: list[dict], expected_count: int | None = None) -> dict | None:
    """Aggregate latest system scans; incomplete systems or metrics fail closed."""
    if not applications:
        return None
    complete, timestamps = _complete_portfolio_scans(applications)
    expected = expected_count if expected_count is not None else len(applications)
    is_complete = len(complete) == expected and len(timestamps) == expected
    status = "completed" if is_complete else "partial"
    maintainability, health = _portfolio_scores(complete, expected)
    return {
        "id": "portfolio",
        "status": status,
        "updated_at": min(timestamps) if len(timestamps) == expected else "",
        "scan": {"status": status},
        "severity_counts": _portfolio_severity_counts(complete),
        "maintainability": maintainability,
        "health": {"overall": {"score": health}},
        "systems_total": expected,
        "systems_measured": len(complete),
    }

def _history_point(record: dict, application: dict, at: datetime | None) -> dict:
    progress = evaluate_record(record, application, at)
    return {
        "scan_id": progress.get("scan_id"),
        "scan_updated_at": progress.get("scan_updated_at"),
        "status": progress.get("status"),
        "actual": progress.get("actual"),
        "met": progress.get("met"),
    }


def _scan_events(applications: list[dict]) -> list[dict]:
    events = []
    for application in applications:
        history = application.get("scan_history")
        if isinstance(history, list):
            events.extend(item for item in history if isinstance(item, dict))
        events.append(application)
    return events


def _system_history(record: dict, system_key: str, applications: list[dict]) -> list[dict]:
    entries = sorted(
        (item for item in _scan_events(applications) if _system_key(item) == system_key),
        key=lambda item: str(item.get("updated_at") or item.get("created_at") or ""),
    )
    return [_history_point(record, item, _scan_datetime(item)) for item in entries[-50:]]


def _portfolio_history(record: dict, applications: list[dict], expected_system_keys: set[str]) -> list[dict]:
    state = {}
    history = []
    for event in sorted(_scan_events(applications), key=lambda item: str(item.get("updated_at") or item.get("created_at") or "")):
        key = _system_key(event)
        if key not in expected_system_keys:
            continue
        state[key] = event
        snapshot = _portfolio_measurement(list(state.values()), len(expected_system_keys))
        at = _scan_datetime(event)
        point = _history_point(record, snapshot or {}, at)
        point["scan_id"] = event.get("id")
        history.append(point)
    return history[-50:]


def _record_payload(item: dict, by_id: dict, by_key: dict, portfolio: dict | None, all_applications: list[dict]) -> dict | None:
    if item.get("scope") != "system":
        progress = evaluate_record(item, portfolio)
        progress["history"] = _portfolio_history(item, all_applications, set(by_key))
        return {**item, "system_name": "", "progress": progress}
    system_key = item.get("system_key") or _system_key(by_id.get(item.get("application_id")) or {})
    system = by_key.get(system_key)
    if not system:
        return None
    current = {**item, "application_id": str(system.get("id") or ""), "system_key": system_key}
    progress = evaluate_record(current, system)
    progress["history"] = _system_history(current, system_key, all_applications)
    system_name = str(system.get("name") or system.get("url") or system_key)
    return {**current, "system_name": system_name, "progress": progress}


def _application_options(applications: list[dict]) -> list[dict]:
    return [
        {
            "id": str(item.get("id") or ""),
            "name": str(item.get("name") or item.get("url") or item.get("id") or "System"),
            "platform": str(item.get("platform") or "Unknown"),
            "scan_status": str((item.get("scan") or {}).get("status") or item.get("status") or "unknown"),
            "updated_at": item.get("updated_at"),
        }
        for item in applications
    ]


def _catalogue_payload() -> dict:
    return {name: {"label": label, "kind": kind, "min": low, "max": high} for name, (label, kind, low, high) in CATALOGUE.items()}


def _records_payload() -> dict:
    all_applications = _visible_applications()
    applications = _latest_systems(all_applications)
    by_id = {str(item.get("id") or ""): item for item in applications}
    by_key = {_system_key(item): item for item in applications}
    portfolio = _portfolio_measurement(applications, len(applications))
    records = [
        result for item in record_store.load()
        if (result := _record_payload(item, by_id, by_key, portfolio, all_applications)) is not None
    ]
    records.sort(key=lambda item: (item.get("status") == "retired", item.get("name", "").lower()))
    return {
        "success": True,
        "records": records,
        "applications": _application_options(applications),
        "catalogue": _catalogue_payload(),
        "measurement_window_days": MAX_AGE_DAYS,
        "can_edit": can_edit(),
        "aggregation": {
            "portfolio_counts": "sum of latest complete scans",
            "portfolio_scores": "arithmetic mean only when every visible system has a measured value",
            "portfolio_freshness": "all visible systems must have a complete scan within the measurement window",
            "history": "up to 50 scan snapshots, ordered by scan timestamp",
        },
    }

def _allowed_application_ids() -> set[str]:
    return {str(item.get("id") or "") for item in _latest_systems(_visible_applications()) if item.get("id")}


def _allowed_systems() -> dict[str, dict]:
    return {_system_key(item): item for item in _latest_systems(_visible_applications())}


def _selected_objective_system(payload: dict, existing: dict | None, systems: dict[str, dict]) -> dict | None:
    selected_id = str(payload.get("application_id") or (existing or {}).get("application_id") or "")
    selected = next((item for item in systems.values() if str(item.get("id") or "") == selected_id), None)
    if selected is not None:
        return selected
    existing_key = str((existing or {}).get("system_key") or "")
    return systems.get(existing_key)


def _normalise_objective_payload(payload: object, existing: dict | None = None) -> object:
    if not isinstance(payload, dict):
        return payload
    scope = payload.get("scope", (existing or {}).get("scope"))
    if scope != "system":
        return {**payload, "system_key": ""} if "scope" in payload or existing is None else payload
    selected = _selected_objective_system(payload, existing, _allowed_systems())
    if selected is None:
        return payload
    return {
        **payload,
        "application_id": str(selected.get("id") or ""),
        "system_key": _system_key(selected),
    }

def _audit_change(target: str, before: dict | None, after: dict) -> None:
    g.audit_target = target
    fields = ("status", "owner", "due_date", "scope", "application_id", "system_key")
    g.audit_metadata = {
        "before": {key: before.get(key) for key in fields if before and before.get(key) is not None},
        "after": {key: after.get(key) for key in fields if after.get(key) is not None},
    }



def _signed_out():
    """Preserve the shared authentication helper imported by existing route tests."""
    return github_auth.enabled() and github_auth.current_user() is None


def _not_allowed():
    return jsonify({"success": False, "error": "Sign in with GitHub or provide deployment credentials to manage objectives."}), 401


def _register_objective_settings_routes(app):

    @app.get("/api/objectives")
    def get_objectives():
        if not can_edit():
            return jsonify({"success": False, "error": "Sign in with GitHub to view portfolio objectives."}), 401
        return jsonify({
            "success": True,
            "objectives": objective_store.load(),
            "catalogue": _catalogue_payload(),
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


def _register_objective_record_read_create_routes(app):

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
        record, problem = create_record(_normalise_objective_payload(request.get_json(silent=True)), _allowed_application_ids(), audit_actor())
        if problem:
            return jsonify({"success": False, "error": problem}), 400
        records.append(record)
        record_store.save(records)
        _audit_change(f"objective:{record['id']}", None, record)
        return jsonify(_records_payload()), 201


def _register_objective_record_update_retire_routes(app):
    @app.patch("/api/objective-records/<objective_id>")
    def edit_objective_record(objective_id: str):
        if not can_edit():
            return _not_allowed()
        records = record_store.load()
        index = next((i for i, item in enumerate(records) if item.get("id") == objective_id), None)
        if index is None:
            return jsonify({"success": False, "error": "Objective not found."}), 404
        before = records[index]
        if before.get("scope") == "system" and (before.get("system_key") or "") not in _allowed_systems():
            return jsonify({"success": False, "error": "Objective not found."}), 404
        if before.get("status") == "retired":
            return jsonify({"success": False, "error": "Retired objectives cannot be edited."}), 409
        updated, problem = update_record(before, _normalise_objective_payload(request.get_json(silent=True), before), _allowed_application_ids(), audit_actor())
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


def _register_objective_record_routes(app):
    _register_objective_record_read_create_routes(app)
    _register_objective_record_update_retire_routes(app)



def _objective_gate_failure(stage: str, error: Exception, status: int = 500):
    log.error(
        "SecGuard objective gate failed: stage=%s exception_type=%s",
        stage,
        type(error).__name__,
    )
    return jsonify({
        "success": False,
        "code": f"objective_gate_{stage}_failed",
        "error": "Objective gate evaluation is temporarily unavailable. Retry after the SecGuard service recovers.",
    }), status


def _objective_gate_payload(
    payload: dict, repository: str, registered: dict | None, head: dict, base: dict
) -> dict:
    return {
        **payload,
        "repository": repository,
        "application_id": str((registered or {}).get("id") or ""),
        "application_key": _system_key(registered) if registered else "",
        "head": head,
        "base": base,
    }


def _unregistered_objective_gate_result(gate_payload: dict):
    try:
        result = gate_evaluation([], gate_payload)
    except Exception as error:
        return None, ("evaluation", error)
    if result.get("code") == "no_applicable_objectives":
        result = {
            "passed": False,
            "code": "repository_not_registered",
            "reason": (
                "No completed SecGuard scan is registered for this repository. "
                "Register the repository and complete a scan before evaluating objectives."
            ),
            "results": [],
        }
    return result, None


def _objective_gate_data(payload: dict):
    repository = str(payload.get("repository") or "").strip().lower()
    head, base = payload.get("head"), payload.get("base")
    if not isinstance(head, dict) or not isinstance(base, dict):
        return None, None, None
    try:
        registered = latest_repository_scans().get(repository)
    except Exception as error:
        return None, None, ("repository_lookup", error)
    gate_payload = _objective_gate_payload(payload, repository, registered, head, base)
    if registered is None:
        result, failure = _unregistered_objective_gate_result(gate_payload)
        return (None, None, failure) if failure else (repository, result, None)
    try:
        result = gate_evaluation(record_store.load(), gate_payload)
    except Exception as error:
        return None, None, ("evaluation", error)
    return repository, result, None

def _register_objective_gate_routes(app):
    @app.post("/api/objective-gates/evaluate")
    def evaluate_objective_gate():
        try:
            authorized = request_is_authorized(SCAN)
        except Exception as error:
            return _objective_gate_failure("authorization", error, 503)
        if not authorized:
            return jsonify({"success": False, "error": "A scan-scoped API key or deployment credential is required."}), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "Send a JSON object containing repository, head, base and generated_at."}), 400
        if not isinstance(payload.get("head"), dict) or not isinstance(payload.get("base"), dict):
            return jsonify({"success": False, "error": "Head and base reports must be JSON objects."}), 400
        repository, result, failure = _objective_gate_data(payload)
        if failure:
            stage, error = failure
            return _objective_gate_failure(stage, error)
        if result is None:
            return jsonify({"success": False, "error": "Head and base reports must be JSON objects."}), 400
        g.audit_target = f"repository:{repository}"
        g.audit_metadata = {"after": {"status": result.get("code", "unknown")}}
        return jsonify({"success": True, **result}), 200 if result["passed"] else 409


def register_routes(app):
    _register_objective_settings_routes(app)
    _register_objective_record_routes(app)
    _register_objective_gate_routes(app)
