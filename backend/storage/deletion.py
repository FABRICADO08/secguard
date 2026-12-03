"""Controlled, auditable application deletion and external tombstone replay."""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from backend.config import settings
from backend.portfolio import triage as portfolio_triage
from backend.storage import application_names, audit, findings, scans, teams
from backend.storage import triage as triage_store

_LOCK = threading.Lock()
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
ARTIFACT_DIRS = ("applications", "reports", "evidence", "uploads", "cache", "exports")


class DeletionLedgerUnavailable(RuntimeError):
    """The external deletion ledger cannot be reached or is not configured."""


def _data_root() -> Path:
    return scans.APPLICATIONS_DIR.parent.resolve()


def ledger_path() -> Path:
    configured = settings.DELETION_LEDGER_PATH
    if settings.PRODUCTION:
        if not configured:
            raise DeletionLedgerUnavailable("A durable external deletion ledger is required in production.")
        path = Path(configured).expanduser()
        if not path.is_absolute():
            raise DeletionLedgerUnavailable("The production deletion ledger path must be absolute.")
        resolved = path.resolve()
        if resolved.is_relative_to(_data_root()):
            raise DeletionLedgerUnavailable("The production deletion ledger must be outside the application data directory.")
        return resolved
    return Path(configured).expanduser().resolve() if configured else _data_root() / "privacy" / "deletion-ledger.jsonl"


def _read_events(path: Path | None = None) -> list[dict[str, Any]]:
    selected = path or ledger_path()
    if not selected.exists():
        return []
    events = []
    with selected.open(encoding="utf-8") as handle:
        for line in handle:
            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise DeletionLedgerUnavailable("The external deletion ledger is corrupt; restore must stop.") from error
            if isinstance(event, dict) and event.get("event"):
                events.append(event)
    return events


def _append(event: dict[str, Any], path: Path | None = None) -> None:
    selected = path or ledger_path()
    line = (json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    with _LOCK:
        selected.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(selected, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            written = 0
            while written < len(line):
                written += os.write(descriptor, line[written:])
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _active_holds(events: list[dict[str, Any]], application_id: str) -> list[dict[str, Any]]:
    holds: dict[str, dict[str, Any]] = {}
    for event in events:
        if event.get("application_id") != application_id:
            continue
        hold_id = str(event.get("hold_id") or "")
        if event.get("event") == "legal_hold.created" and hold_id:
            holds[hold_id] = event
        elif event.get("event") == "legal_hold.released":
            holds.pop(hold_id, None)
    now = time.time()
    return [
        hold for hold in holds.values()
        if not hold.get("expires_at") or float(hold["expires_at"]) > now
    ]


def _latest_request(events: list[dict[str, Any]], request_id: str) -> dict[str, Any] | None:
    return next((event for event in reversed(events) if event.get("request_id") == request_id), None)


def _system(application: dict[str, Any] | None, supplied: str = "") -> str:
    return supplied or (portfolio_triage.system_key(application) if application else "")


def _repository(application: dict[str, Any] | None, supplied: str = "") -> str:
    if supplied:
        return supplied.lower()
    repository = (application or {}).get("repository") or {}
    if isinstance(repository, dict):
        repository = (repository.get("repository") or {}).get("name") or ""
    return str(repository).lower()


def _safe_child(parent: Path, child: str) -> Path:
    candidate = (parent / child).resolve()
    if candidate.parent != parent.resolve():
        raise ValueError("Unsafe deletion path.")
    return candidate


def _remove_artifact_directories(application_id: str, data_root: Path) -> list[str]:
    removed = []
    for category in ARTIFACT_DIRS:
        parent = data_root / category
        candidate = _safe_child(parent, application_id)
        if candidate.is_symlink():
            candidate.unlink()
            removed.append(category)
        elif candidate.is_dir():
            import shutil
            shutil.rmtree(candidate)
            removed.append(category)
    return removed


def preview(application_id: str) -> dict[str, Any]:
    exists = scans.application_exists(application_id)
    application = scans.load_application(application_id) if exists else None
    system = _system(application)
    records = triage_store.load_system(system) if system else {}
    ticket_count = sum(bool(record.get("ticket")) for record in records.values())
    team_count = sum(application_id in team.get("applications", []) for team in teams.load())
    data_root = _data_root()
    return {
        "application_id": application_id,
        "exists": exists,
        "findings": len(findings.load_findings(application_id)) if exists else 0,
        "triage_records": len(records),
        "ticket_links": ticket_count,
        "team_references": team_count,
        "artifact_directories": [
            category for category in ARTIFACT_DIRS
            if (data_root / category / application_id).exists()
        ],
        "active_legal_holds": _active_holds(_read_events(), application_id),
        "audit_history": "retained as immutable security evidence",
    }


def create_legal_hold(application_id: str, reason: str, actor: str, scope: str = "all", expires_at: float | None = None) -> dict[str, Any]:
    if not reason.strip():
        raise ValueError("A legal-hold reason is required.")
    if expires_at is not None and expires_at <= time.time():
        raise ValueError("A legal hold expiry must be in the future.")
    if scope not in {"all", "application", "findings", "files", "integration", "audit"}:
        raise ValueError("Unsupported legal-hold scope.")
    if not scans.application_exists(application_id):
        raise FileNotFoundError("Application not found.")
    hold = {
        "event": "legal_hold.created",
        "hold_id": str(uuid.uuid4()),
        "application_id": application_id,
        "scope": scope,
        "reason": reason.strip()[:500],
        "actor": actor,
        "at": time.time(),
        "expires_at": expires_at,
    }
    _append(hold)
    audit.record({
        "at": hold["at"], "actor": actor, "action": "privacy.legal_hold.create",
        "target": f"application:{application_id}", "method": "POST",
        "path": "/api/legal-holds", "status": 201, "outcome": "success",
        "address": "", "request_id": "", "metadata": {"hold_id": hold["hold_id"], "scope": scope},
    })
    return hold


def release_legal_hold(application_id: str, hold_id: str, reason: str, actor: str) -> dict[str, Any]:
    if not reason.strip():
        raise ValueError("A release reason is required.")
    holds = {item["hold_id"]: item for item in _active_holds(_read_events(), application_id)}
    if hold_id not in holds:
        raise FileNotFoundError("Active legal hold not found.")
    event = {
        "event": "legal_hold.released", "hold_id": hold_id,
        "application_id": application_id, "reason": reason.strip()[:500],
        "actor": actor, "at": time.time(),
    }
    _append(event)
    audit.record({
        "at": event["at"], "actor": actor, "action": "privacy.legal_hold.release",
        "target": f"application:{application_id}", "method": "DELETE",
        "path": "/api/legal-holds", "status": 200, "outcome": "success",
        "address": "", "request_id": "", "metadata": {"hold_id": hold_id},
    })
    return event


def _cleanup(
    application_id: str,
    system: str = "",
    repository: str = "",
    data_root: Path | None = None,
) -> dict[str, Any]:
    root = data_root or _data_root()
    application = scans.load_application(application_id) if scans.application_exists(application_id) else None
    resolved_system = _system(application, system)
    resolved_repository = _repository(application, repository)
    tickets = 0
    if resolved_system:
        records = triage_store.load_system(resolved_system)
        tickets = sum(bool(record.get("ticket")) for record in records.values())

    failures = []
    removed = []
    if application is not None:
        try:
            if scans.delete_application(application_id):
                removed.append("application_and_findings")
            else:
                failures.append({"component": "application_and_findings", "error": "delete_not_confirmed"})
        except Exception as error:
            failures.append({"component": "application_and_findings", "error": type(error).__name__})

    remaining = []
    if resolved_system:
        remaining = [
            item for item in scans.list_applications()
            if _system(item) == resolved_system
        ]
    if resolved_system and not remaining:
        try:
            triage_store.delete_system(resolved_system)
            removed.append("finding_triage_and_ticket_links")
        except Exception as error:
            failures.append({"component": "finding_triage", "error": type(error).__name__})
        if resolved_repository:
            try:
                application_names.delete_name(resolved_repository)
                removed.append("application_name")
            except Exception as error:
                failures.append({"component": "application_name", "error": type(error).__name__})

    try:
        removed_teams = teams.remove_application(application_id)
        if removed_teams:
            removed.append("team_references")
    except Exception as error:
        failures.append({"component": "team_references", "error": type(error).__name__})

    try:
        removed.extend(_remove_artifact_directories(application_id, root))
    except Exception as error:
        failures.append({"component": "uploaded_or_derived_files", "error": type(error).__name__})

    external_followup = []
    if tickets and not remaining:
        external_followup.append({
            "component": "external_ticket_system",
            "count": tickets,
            "action": "Review and redact/delete tracker records under the provider's own retention and legal-hold policy.",
        })
    return {
        "removed": sorted(set(removed)),
        "failures": failures,
        "external_followup": external_followup,
    }


def request_delete(
    application_id: str,
    reason: str,
    actor: str,
    request_id: str | None = None,
    retry: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    if not application_id or not reason.strip():
        raise ValueError("Application ID and deletion reason are required.")
    request_id = request_id or str(uuid.uuid4())
    if not _REQUEST_ID.fullmatch(request_id):
        raise ValueError("Invalid deletion request ID.")
    if dry_run:
        return {"request_id": request_id, "status": "preview", "preview": preview(application_id)}

    events = _read_events()
    previous = _latest_request(events, request_id)
    if previous:
        previous_status = previous.get("status")
        if previous_status in {"completed", "held"}:
            return previous
        if not retry:
            return previous
    holds = [hold for hold in _active_holds(events, application_id) if hold.get("scope") != "audit"]
    if holds:
        blocked = {
            "event": "deletion.blocked", "request_id": request_id,
            "application_id": application_id, "status": "held",
            "actor": actor, "at": time.time(),
            "hold_ids": [hold["hold_id"] for hold in holds],
        }
        _append(blocked)
        return blocked

    application = scans.load_application(application_id) if scans.application_exists(application_id) else None
    original = next(
        (event for event in events if event.get("event") == "deletion.requested" and event.get("request_id") == request_id),
        {},
    )
    system = _system(application, str(original.get("system") or ""))
    repository = _repository(application, str(original.get("repository") or ""))
    request_event = {
        "event": "deletion.requested", "request_id": request_id,
        "application_id": application_id, "system": system, "repository": repository,
        "reason": reason.strip()[:500], "actor": actor, "at": time.time(),
    }
    _append(request_event)
    audit.record({
        "at": request_event["at"], "actor": actor, "action": "privacy.deletion.request",
        "target": f"application:{application_id}", "method": "DELETE",
        "path": "/api/applications", "status": 202, "outcome": "success",
        "address": "", "request_id": request_id, "metadata": {"request_id": request_id},
    })

    result = _cleanup(application_id, system, repository)
    previous_followup = previous.get("external_followup", []) if previous else []
    external_followup = result["external_followup"] or previous_followup
    status = "partial" if result["failures"] or external_followup else "completed"
    final = {
        "event": f"deletion.{status}", "request_id": request_id,
        "application_id": application_id, "status": status,
        "removed": result["removed"], "failures": result["failures"],
        "external_followup": external_followup, "at": time.time(),
    }
    _append(final)
    audit.record({
        "at": final["at"], "actor": actor, "action": f"privacy.deletion.{status}",
        "target": f"application:{application_id}", "method": "DELETE",
        "path": "/api/applications", "status": 200 if status == "completed" else 207,
        "outcome": "success" if status == "completed" else "failure",
        "address": "", "request_id": request_id,
        "metadata": {"removed": result["removed"], "failure_count": len(result["failures"])},
    })
    return final


def request_status(request_id: str) -> dict[str, Any] | None:
    return _latest_request(_read_events(), request_id)



def resolve_external_followup(request_id: str, evidence: str, actor: str) -> dict[str, Any]:
    """Record an operator attestation that external records were handled."""
    if not evidence.strip():
        raise ValueError("Evidence describing the external cleanup is required.")
    previous = request_status(request_id)
    if not previous or previous.get("status") != "partial" or not previous.get("external_followup"):
        raise FileNotFoundError("No unresolved external deletion follow-up exists for this request.")
    event = {
        "event": "deletion.external_followup_resolved",
        "request_id": request_id,
        "application_id": previous.get("application_id", ""),
        "status": "completed",
        "external_followup": [],
        "evidence": evidence.strip()[:500],
        "actor": actor,
        "at": time.time(),
    }
    _append(event)
    audit.record({
        "at": event["at"], "actor": actor, "action": "privacy.deletion.external_followup.resolve",
        "target": f"application:{event['application_id']}", "method": "POST",
        "path": "/api/deletion-requests", "status": 200, "outcome": "success",
        "address": "", "request_id": request_id, "metadata": {"request_id": request_id},
    })
    return event


def replay_ledger(ledger_file: str | Path, data_dir: str | Path) -> list[dict[str, Any]]:
    """Reapply every completed or interrupted deletion before a restored app is reopened."""
    ledger = Path(ledger_file).resolve()
    events = _read_events(ledger)
    requests: dict[str, dict[str, Any]] = {}
    latest: dict[str, dict[str, Any]] = {}
    for event in events:
        request_id = str(event.get("request_id") or "")
        if event.get("event") == "deletion.requested" and request_id:
            requests[request_id] = event
        if request_id:
            latest[request_id] = event
    holds_by_app: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        application_id = str(event.get("application_id") or "")
        if application_id:
            holds_by_app[application_id] = _active_holds(events, application_id)

    root = Path(data_dir).resolve()
    original_apps = scans.APPLICATIONS_DIR
    scans.APPLICATIONS_DIR = root / "applications"
    results = []
    try:
        for request_id, request_event in requests.items():
            status_event = latest.get(request_id, {})
            if status_event.get("event") == "deletion.blocked":
                continue
            application_id = str(request_event.get("application_id") or "")
            if any(hold.get("scope") != "audit" for hold in holds_by_app.get(application_id, [])):
                continue
            result = _cleanup(
                application_id,
                str(request_event.get("system") or ""),
                str(request_event.get("repository") or ""),
                root,
            )
            if result["failures"]:
                failure = {
                    "event": "deletion.replay_failed", "request_id": request_id,
                    "application_id": application_id, "failures": result["failures"],
                    "at": time.time(),
                }
                _append(failure, ledger)
                raise DeletionLedgerUnavailable("A deletion tombstone could not be fully replayed; keep the restored service offline.")
            resolved_followup = status_event.get("event") == "deletion.external_followup_resolved"
            followup = [] if resolved_followup else (result["external_followup"] or status_event.get("external_followup", []))
            replayed = {
                "event": "deletion.replayed", "request_id": request_id,
                "application_id": application_id,
                "status": "partial" if followup else "completed",
                "removed": result["removed"], "external_followup": followup,
                "at": time.time(),
            }
            _append(replayed, ledger)
            audit.record({
                "at": replayed["at"], "actor": "system:restore-replay",
                "action": "privacy.deletion.replay", "target": f"application:{application_id}",
                "method": "RESTORE", "path": "/api/restore/replay", "status": 200,
                "outcome": "success", "address": "", "request_id": request_id,
                "metadata": {"removed": result["removed"]},
            })
            results.append(replayed)
    finally:
        scans.APPLICATIONS_DIR = original_apps
    return results
