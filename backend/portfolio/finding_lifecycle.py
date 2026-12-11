"""Persist finding observation history across successive scans of one system."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from backend.portfolio import triage
from backend.portfolio.summary import finding_key
from backend.storage import triage as triage_store
from backend.storage.findings import load_findings
from backend.storage.scans import application_exists, list_applications, load_application

MAX_LIFECYCLE_HISTORY = 200


def _moment(application: dict[str, Any]) -> str:
    return str(application.get("updated_at") or application.get("created_at") or datetime.now(timezone.utc).isoformat())


def _evidence_hash(finding: dict[str, Any]) -> str:
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    payload = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _event(history: list[dict[str, Any]], moment: str, event: str, **details: Any) -> list[dict[str, Any]]:
    return (history + [{"at": moment, "event": event, **details}])[-MAX_LIFECYCLE_HISTORY:]


def _previous_scan_findings(application_id: str, system: str) -> list[dict[str, Any]]:
    previous = [
        item for item in list_applications()
        if str(item.get("id") or "") != application_id
        and triage.system_key(item) == system
        and str(item.get("status") or "").lower() not in {"partial", "failed", "cancelled", "unsupported"}
    ]
    previous.sort(key=lambda item: str(item.get("updated_at") or item.get("created_at") or ""))
    return load_findings(str(previous[-1]["id"])) if previous else []


def _next_lifecycle_status(key: str, previous_keys: set[str], previous_record: dict[str, Any]) -> str:
    if key in previous_keys:
        return "persistent"
    if previous_record.get("lifecycle_status") == "resolved":
        return "regressed"
    return "new"


def _observation_history(
    previous_record: dict[str, Any],
    status: str,
    digest: str,
    moment: str,
) -> list[dict[str, Any]]:
    history = list(previous_record.get("lifecycle_history") or [])
    prior_status = str(previous_record.get("lifecycle_status") or "")
    if not previous_record.get("first_seen"):
        history = _event(history, moment, "first_seen")
    if prior_status != status:
        history = _event(history, moment, "status_changed", **{"from": prior_status or "untracked", "to": status})
    old_digest = str(previous_record.get("evidence_hash") or "")
    if old_digest and old_digest != digest:
        history = _event(history, moment, "evidence_changed", previous_sha256=old_digest, current_sha256=digest)
    return history


def _observation_state(
    finding: dict[str, Any],
    previous_keys: set[str],
    previous_record: dict[str, Any],
    moment: str,
) -> tuple[str, str, list[dict[str, Any]]]:
    key = finding_key(finding)
    digest = _evidence_hash(finding)
    status = _next_lifecycle_status(key, previous_keys, previous_record)
    history = _observation_history(previous_record, status, digest, moment)
    return status, digest, history

def _save_observation(
    system: str,
    finding: dict[str, Any],
    status: str,
    digest: str,
    history: list[dict[str, Any]],
    moment: str,
) -> None:
    key = finding_key(finding)

    def change(previous: dict[str, Any]) -> tuple[dict[str, Any], str]:
        updated = {
            **previous,
            "first_seen": previous.get("first_seen") or str(finding.get("detected_at") or moment),
            "last_seen": moment,
            "lifecycle_status": status,
            "scan_count": int(previous.get("scan_count") or 0) + 1,
            "evidence_hash": digest,
            "lifecycle_history": history,
        }
        updated.pop("resolved_at", None)
        return updated, ""

    triage_store.update_record(system, key, change)


def _resolve_missing(
    system: str,
    previous_keys: set[str],
    current_keys: set[str],
    records: dict[str, dict[str, Any]],
    moment: str,
) -> None:
    for key in previous_keys - current_keys:
        previous = records.get(key) or {}
        if previous.get("lifecycle_status") == "resolved":
            continue
        history = list(previous.get("lifecycle_history") or [])
        history = _event(
            history,
            moment,
            "status_changed",
            **{"from": previous.get("lifecycle_status") or "persistent", "to": "resolved"},
        )

        def change(record: dict[str, Any]) -> tuple[dict[str, Any], str]:
            return {
                **record,
                "lifecycle_status": "resolved",
                "resolved_at": moment,
                "lifecycle_history": history,
            }, ""

        triage_store.update_record(system, key, change)


def record_scan(application_id: str, findings: list[dict[str, Any]]) -> None:
    """Record first/last-seen, resolution/regression and evidence changes.

    Existing JSONB triage records are extended in place. No destructive
    migration is required, and ticket references/dispositions are retained.
    """
    if not application_exists(application_id):
        return
    application = load_application(application_id)
    system = triage.system_key(application)
    moment = _moment(application)
    previous_findings = _previous_scan_findings(application_id, system)
    previous_keys = {finding_key(item) for item in previous_findings}
    current_keys = {finding_key(item) for item in findings}
    records = triage_store.load_system(system)

    for finding in findings:
        status, digest, history = _observation_state(
            finding, previous_keys, records.get(finding_key(finding)) or {}, moment
        )
        _save_observation(system, finding, status, digest, history, moment)

    # A partial scan can prove that an observed finding still exists, but it
    # cannot prove that an unobserved finding has been fixed. Only complete
    # scans are allowed to transition missing findings to resolved.
    if str(application.get("status") or "").lower() != "partial":
        _resolve_missing(system, previous_keys, current_keys, records, moment)
