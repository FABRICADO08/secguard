"""Idempotent application deletion with legal holds and partial-failure reporting."""
from __future__ import annotations

import re
from typing import Any

from backend.portfolio.triage import system_key
from backend.storage import application_names, privacy, scans, teams, triage

REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{8,80}")


def _repository(application: dict[str, Any] | None) -> str:
    value = (application or {}).get("repository") or {}
    if isinstance(value, dict):
        value = (value.get("repository") or {}).get("name") or ""
    return str(value).strip().lower()


def _previous_result(application_id: str, request_id: str):
    previous = privacy.latest_event(request_id)
    if previous and previous["application_id"] != application_id:
        return previous, {"status": "conflict", "error": "This request_id is already assigned to another application."}
    if previous and previous["event"] == "completed":
        return previous, {"status": "completed", "request_id": request_id, "application_id": application_id, "idempotent": True}
    return previous, None


def _deletion_details(application_id: str, previous: dict[str, Any] | None) -> dict[str, Any]:
    details = dict((previous or {}).get("details") or {})
    if scans.application_exists(application_id):
        application = scans.load_application(application_id)
        details.setdefault("repository", _repository(application))
        details.setdefault("system", system_key(application))
    return details


def _cleanup(application_id: str, details: dict[str, Any]) -> list[dict[str, str]]:
    failures = []
    repository = str(details.get("repository") or "")
    system = str(details.get("system") or "")
    steps = [
        ("finding_triage", lambda: triage.delete_system(system) if system else None),
        ("team_assignments", lambda: teams.remove_application_keys({application_id.lower(), repository})),
        ("application_name", lambda: application_names.remove_name(repository) if repository else None),
        ("application_and_findings", lambda: scans.delete_application(application_id)),
    ]
    for name, operation in steps:
        try:
            operation()
        except Exception as error:  # noqa: BLE001
            failures.append({"step": name, "error": type(error).__name__})
    if scans.application_exists(application_id):
        failures.append({"step": "application_and_findings", "error": "DeletionNotConfirmed"})
    return failures


def _execute_locked(application_id: str, request_id: str, actor: str) -> dict[str, Any]:
    """Delete all SecGuard-owned records; retries resume safely after partial failure."""
    if not REQUEST_ID.fullmatch(request_id or ""):
        return {"status": "invalid", "error": "request_id must be 8-80 safe characters."}

    previous, response = _previous_result(application_id, request_id)
    if response:
        return response
    if previous is None and not scans.application_exists(application_id):
        return {"status": "not_found", "error": "Application not found."}

    hold = privacy.active_hold(application_id)
    if hold:
        privacy.record_event(request_id, application_id, "blocked_by_legal_hold", actor, {"hold_id": hold["hold_id"]})
        return {"status": "held", "request_id": request_id, "hold_id": hold["hold_id"]}

    details = _deletion_details(application_id, previous)
    details.pop("failures", None)
    privacy.record_event(request_id, application_id, "started", actor, details)
    failures = _cleanup(application_id, details)
    if failures:
        privacy.record_event(request_id, application_id, "partial", actor, {"failures": failures, **details})
        return {"status": "partial", "request_id": request_id, "application_id": application_id, "failures": failures}

    details.pop("failures", None)
    privacy.record_event(request_id, application_id, "completed", actor, {
        "removed": ["application", "findings", "scan files and evidence", "finding triage",
                    "team assignments", "application display name"],
        **details,
    })
    return {"status": "completed", "request_id": request_id, "application_id": application_id, "idempotent": False}



def execute(application_id: str, request_id: str, actor: str) -> dict[str, Any]:
    """Serialize the complete deletion lifecycle with legal-hold changes."""
    if not REQUEST_ID.fullmatch(request_id or ""):
        return {"status": "invalid", "error": "request_id must be 8-80 safe characters."}
    with privacy.application_lock(f"request:{request_id}"):
        with privacy.application_lock(application_id):
            return _execute_locked(application_id, request_id, actor)
