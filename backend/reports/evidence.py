"""Integrity-verifiable, secret-minimised evidence packages for a single system."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from backend.notifications.alerts import _safe_finding_title
from backend.portfolio.objectives import evaluate


def _text(value: object, limit: int = 256) -> str:
    return str(value or "").strip()[:limit]


def _scan_provenance(application: dict[str, Any]) -> dict[str, Any]:
    repository = application.get("repository") if isinstance(application.get("repository"), dict) else {}
    scan = repository.get("scan") if isinstance(repository.get("scan"), dict) else {}
    scan = scan or (application.get("scan") if isinstance(application.get("scan"), dict) else {})
    allowed = (
        "id", "status", "source", "started_at", "completed_at", "created_at",
        "updated_at", "commit_sha", "workflow_run_id", "workflow_url", "branch",
    )
    return {key: scan[key] for key in allowed if scan.get(key) is not None}


def _finding_record(finding: dict[str, Any]) -> dict[str, Any]:
    workflow = finding.get("workflow") if isinstance(finding.get("workflow"), dict) else {}
    return {
        "id": _text(finding.get("id") or finding.get("fingerprint"), 160),
        "rule_id": _text(finding.get("rule_id"), 100),
        "severity": _text(finding.get("severity"), 32).lower(),
        "title": _safe_finding_title(_text(finding.get("title"), 500)),
        "category": _text(finding.get("category"), 100),
        "status": _text(workflow.get("status") or finding.get("status"), 32),
        "detected_at": _text(finding.get("detected_at") or finding.get("created_at"), 64),
    }


def _audit_record(event: dict[str, Any]) -> dict[str, Any]:
    # Deliberately exclude address, metadata, request bodies and arbitrary event payloads.
    fields = ("at", "actor", "action", "target", "method", "path", "status", "outcome", "request_id")
    return {key: event.get(key) for key in fields}


def _scan_summary(application: dict[str, Any]) -> dict[str, Any]:
    security = application.get("security") if isinstance(application.get("security"), dict) else {}
    repository = application.get("repository") if isinstance(application.get("repository"), dict) else {}
    maintainability = repository.get("maintainability") or application.get("maintainability") or {}
    rating = maintainability.get("rating") if isinstance(maintainability, dict) else None
    return {
        "severity_counts": security.get("severity_counts") or application.get("severity_counts") or {},
        "maintainability": rating,
        "health": repository.get("health") or application.get("health") or {},
    }


def _system_identity(application: dict[str, Any]) -> dict[str, str]:
    repository = application.get("repository") if isinstance(application.get("repository"), dict) else {}
    repository_data = repository.get("repository") if isinstance(repository.get("repository"), dict) else {}
    return {
        "id": _text(application.get("id"), 160),
        "name": _text(application.get("name") or repository_data.get("name"), 200),
        "platform": _text(application.get("platform"), 80),
    }


def _evidence_payload(application, findings, audit_events, objectives, created):
    summary = _scan_summary(application)
    return {
        "schema_version": "secguard.evidence.v1",
        "generated_at": created,
        "system": _system_identity(application),
        "scan_provenance": _scan_provenance(application),
        "scan_summary": summary,
        "policy_outcomes": evaluate(objectives, summary),
        "findings": [_finding_record(item) for item in findings if isinstance(item, dict)],
        "audit_events": [_audit_record(item) for item in audit_events if isinstance(item, dict)],
        "limitations": [
            "Finding source evidence, source-code snippets, raw locations, credentials and arbitrary metadata are intentionally excluded.",
            "This package is an export of the records available at generation time, not a legal certification.",
        ],
    }


def _manifest_bytes(payload, evidence):
    manifest = {
        "schema_version": "secguard.evidence-manifest.v1",
        "generated_at": payload["generated_at"],
        "system_id": payload["system"]["id"],
        "files": {"evidence.json": {"sha256": hashlib.sha256(evidence).hexdigest(), "size_bytes": len(evidence)}},
    }
    return json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")


def _zip_bytes(evidence, manifest):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("evidence.json", evidence)
        archive.writestr("manifest.json", manifest)
    return output.getvalue()


def build_evidence_package(
    application: dict[str, Any],
    findings: list[dict[str, Any]],
    audit_events: list[dict[str, Any]],
    objectives: dict[str, Any],
    generated_at: datetime | None = None,
) -> bytes:
    """Build a ZIP with bounded evidence fields and a SHA-256 integrity manifest."""
    created = (generated_at or datetime.now(UTC)).astimezone(UTC).isoformat(timespec="seconds")
    payload = _evidence_payload(application, findings, audit_events, objectives, created)
    evidence = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _zip_bytes(evidence, _manifest_bytes(payload, evidence))



@dataclass(frozen=True)
class PortfolioEvidenceData:
    applications: list[dict[str, Any]]
    findings_by_application: dict[str, list[dict[str, Any]]]
    audit_events_by_application: dict[str, list[dict[str, Any]]]
    portfolio_audit_events: list[dict[str, Any]]
    objectives: dict[str, Any]
    time_window: dict[str, str]
    generated_at: datetime | None = None


def _created_at(data: PortfolioEvidenceData) -> str:
    created = data.generated_at or datetime.now(UTC)
    return created.astimezone(UTC).isoformat(timespec="seconds")


def _archive_json(archive, filename, payload, file_manifest):
    content = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    archive.writestr(filename, content)
    file_manifest[filename] = {"sha256": hashlib.sha256(content).hexdigest(), "size_bytes": len(content)}


def _system_evidence_entry(archive, application, data, file_manifest):
    system_id = _text(application.get("id"), 160)
    if not system_id:
        return None
    safe_id = "".join(char if char.isalnum() or char in "._-" else "_" for char in system_id).strip("._")
    filename = f"systems/{safe_id or 'system'}.json"
    payload = _evidence_payload(
        application,
        data.findings_by_application.get(system_id, []),
        data.audit_events_by_application.get(system_id, []),
        data.objectives,
        _created_at(data),
    )
    payload["time_window"] = dict(data.time_window)
    _archive_json(archive, filename, payload, file_manifest)
    return {
        "id": system_id,
        "name": payload["system"]["name"],
        "platform": payload["system"]["platform"],
        "file": filename,
    }


def _portfolio_index(data, systems):
    return {
        "schema_version": "secguard.portfolio-evidence.v1",
        "generated_at": _created_at(data),
        "time_window": dict(data.time_window),
        "system_count": len(systems),
        "systems": systems,
        "limitations": [
            "Only systems visible to the requesting SecGuard identity are included.",
            "Finding source evidence, source-code snippets, raw locations, credentials and arbitrary metadata are intentionally excluded.",
            "The archive is an export of records available at generation time, not a legal certification.",
        ],
    }


def build_portfolio_evidence_package(data: PortfolioEvidenceData) -> bytes:
    """Build one integrity-verifiable evidence archive for a selected portfolio."""
    data = replace(data, generated_at=data.generated_at or datetime.now(UTC))
    output = io.BytesIO()
    file_manifest: dict[str, dict[str, Any]] = {}
    systems = []
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for application in data.applications:
            entry = _system_evidence_entry(archive, application, data, file_manifest)
            if entry:
                systems.append(entry)
        audit = {"schema_version": "secguard.portfolio-audit.v1", "events": [
            _audit_record(item) for item in data.portfolio_audit_events if isinstance(item, dict)
        ]}
        _archive_json(archive, "portfolio-audit.json", audit, file_manifest)
        _archive_json(archive, "index.json", _portfolio_index(data, systems), file_manifest)
        manifest = {
            "schema_version": "secguard.portfolio-evidence-manifest.v1",
            "generated_at": _created_at(data),
            "time_window": dict(data.time_window),
            "system_count": len(systems),
            "files": file_manifest,
        }
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8"))
    return output.getvalue()
