"""Persist finding observation history across successive scans of one system.

The lifecycle is separate from analyst triage: a finding can be technically
resolved while its disposition/ticket history remains available for audit.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from backend.portfolio.summary import finding_key, lineage_key
from backend.portfolio import triage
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


def record_scan(application_id: str, findings: list[dict[str, Any]]) -> None:
    """Record first/last-seen, resolution/regression and evidence changes.

    The current scan must already be persisted. Existing JSONB triage records
    are extended in place, so old installations require no destructive schema
    migration and ticket references/analyst decisions are retained.
    """
    if not application_exists(application_id):
        return

    application = load_application(application_id)
    system = triage.system_key(application)
    lineage = lineage_key(application)
    moment = _moment(application)

    prior_scans = [
        item for item in list_applications()
        if str(item.get("id") or "") != application_id and lineage_key(item) == lineage
    ]
    prior_scans.sort(key=lambda item: str(item.get("updated_at") or item.get("created_at") or ""))
    previous_findings = load_findings(str(prior_scans[-1]["id"])) if prior_scans else []
    previous_keys = {finding_key(item) for item in previous_findings}
    current_keys = {finding_key(item) for item in findings}
    records = triage_store.load_system(system)

    for finding in findings:
        key = finding_key(finding)
        prior_record = records.get(key) or {}
        digest = _evidence_hash(finding)
        was_seen = bool(prior_record.get("first_seen"))
        prior_lifecycle = str(prior_record.get("lifecycle_status") or "")
        if key in previous_keys:
            lifecycle_status = "persistent"
        elif prior_lifecycle == "resolved":
            lifecycle_status = "regressed"
        else:
            lifecycle_status = "new"

        history = list(prior_record.get("lifecycle_history") or [])
        if not was_seen:
            history = _event(history, moment, "first_seen")
        if prior_lifecycle != lifecycle_status:
            history = _event(history, moment, "status_changed", **{"from": prior_lifecycle or "untracked", "to": lifecycle_status})
        old_digest = str(prior_record.get("evidence_hash") or "")
        if old_digest and old_digest != digest:
            history = _event(history, moment, "evidence_changed", previous_sha256=old_digest, current_sha256=digest)

        def save(previous: dict[str, Any], *, _finding=finding, _digest=digest, _status=lifecycle_status, _history=history, _was_seen=was_seen):
            updated = {
                **previous,
                "first_seen": previous.get("first_seen") or str(_finding.get("detected_at") or moment),
                "last_seen": moment,
                "lifecycle_status": _status,
                "scan_count": int(previous.get("scan_count") or 0) + 1,
                "evidence_hash": _digest,
                "lifecycle_history": _history,
            }
            if _status != "resolved":
                updated.pop("resolved_at", None)
            return updated, ""

        triage_store.update_record(system, key, save)

    for key in previous_keys - current_keys:
        previous_record = records.get(key) or {}
        if previous_record.get("lifecycle_status") == "resolved":
            continue
        history = list(previous_record.get("lifecycle_history") or [])
        history = _event(history, moment, "status_changed", **{"from": previous_record.get("lifecycle_status") or "persistent", "to": "resolved"})

        def resolve(previous: dict[str, Any], *, _history=history):
            return {
                **previous,
                "lifecycle_status": "resolved",
                "resolved_at": moment,
                "lifecycle_history": _history,
            }, ""

        triage_store.update_record(system, key, resolve)
