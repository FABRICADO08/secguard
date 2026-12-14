"""Hybrid application scan-target records and backwards-compatible hydration."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from backend.security.url_redaction import redact_url

TARGET_TYPES = frozenset({"url", "repository", "mendix", "outsystems"})
SCHEDULES = frozenset({"manual", "daily"})
_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _target_id(target_type: str, source: str) -> str:
    digest = hashlib.sha256(f"{target_type.lower()}\0{source.lower()}".encode()).hexdigest()
    return f"target-{digest[:20]}"


def _repository_source(value: str) -> str:
    source = str(value or "").strip()
    if source.startswith(("https://github.com/", "http://github.com/")):
        parts = [item for item in urlsplit(source).path.split("/") if item]
        source = "/".join(parts[:2])
    if source.lower().endswith(".git"):
        source = source[:-4]
    if not _REPOSITORY.fullmatch(source):
        raise ValueError("Repository targets must identify a GitHub owner/repository.")
    return source


def _url_source(value: str) -> str:
    source = str(value or "").strip()
    parts = urlsplit(source)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        raise ValueError("URL targets must be public HTTP or HTTPS URLs without embedded credentials.")
    return redact_url(source)


def _model_source(value: str, target_type: str) -> str:
    source = str(value or "").strip().replace("\\", "/").rsplit("/", 1)[-1]
    source = "".join(char for char in source if char.isprintable() and char not in "<>\"'&")
    if not source:
        source = f"{target_type}-model"
    return source[:128]


def create_target(
    target_type: str,
    source: str,
    label: str = "",
) -> dict[str, Any]:
    """Create a validated target record without storing uploaded source contents."""
    kind = str(target_type or "").strip().lower()
    if kind not in TARGET_TYPES:
        raise ValueError("Target type must be url, repository, mendix or outsystems.")
    canonical = (
        _url_source(source) if kind == "url"
        else _repository_source(source) if kind == "repository"
        else _model_source(source, kind)
    )
    default_label = (
        canonical if kind in {"url", "repository"}
        else f"{kind.title()} · {canonical}"
    )
    return {
        "id": _target_id(kind, canonical),
        "type": kind,
        "label": str(label or default_label).strip()[:120] or default_label,
        "source": canonical,
        "enabled": True,
        "schedule": "daily" if kind in {"url", "repository"} else "manual",
        "status": "pending",
        "created_at": _now(),
        "updated_at": _now(),
        "last_scan": None,
        "history": [],
    }


def _legacy_target(
    kind: str,
    source: str,
    application: dict[str, Any],
) -> dict[str, Any] | None:
    try:
        target = create_target(kind, source, str(application.get("name") or ""))
    except ValueError:
        return None
    status = str(application.get("status") or "pending")
    target["status"] = (
        "completed" if status in {"analyzed", "analysis_completed"}
        else "partial" if status in {"partial", "certificate_rejected"}
        else "failed" if status in {"failed", "unsupported", "invalid_export"}
        else "pending"
    )
    target["created_at"] = str(application.get("created_at") or target["created_at"])
    target["updated_at"] = str(application.get("updated_at") or target["updated_at"])
    target["last_scan"] = {
        "application_id": str(application.get("id") or ""),
        "status": target["status"],
        "completed_at": str(application.get("updated_at") or ""),
        "provenance": _legacy_provenance(application),
    }
    return target


def _legacy_provenance(application: dict[str, Any]) -> dict[str, Any]:
    repository = application.get("repository")
    repository = repository if isinstance(repository, dict) else {}
    report_repository = repository.get("repository")
    report_repository = report_repository if isinstance(report_repository, dict) else {}
    scan = repository.get("scan")
    scan = scan if isinstance(scan, dict) else {}
    return {
        "repository": str(report_repository.get("name") or ""),
        "commit": str(scan.get("commit") or ""),
        "ref": str(scan.get("ref") or ""),
        "model_version": str((application.get("model") or {}).get("studio_pro_version") or ""),
    }


def hydrate_targets(application: dict[str, Any]) -> list[dict[str, Any]]:
    """Return stored targets, or infer a legacy target without changing its ID/history."""
    current = application.get("scan_targets")
    if isinstance(current, list) and current:
        return [item for item in current if isinstance(item, dict)]
    inferred = []
    repository = application.get("repository")
    repository = repository if isinstance(repository, dict) else {}
    repository_data = repository.get("repository")
    repository_data = repository_data if isinstance(repository_data, dict) else {}
    repository_name = str(repository_data.get("name") or "")
    if str(application.get("platform") or "").lower() == "repository" or repository_name:
        if repository_name:
            target = _legacy_target("repository", repository_name, application)
            if target:
                inferred.append(target)
    requested = str(application.get("requested_url") or "")
    lowered = requested.lower()
    if lowered.startswith(("http://", "https://")):
        target = _legacy_target("url", requested, application)
        if target:
            inferred.append(target)
    elif lowered.startswith("mendix-model://"):
        target = _legacy_target("mendix", requested.split("://", 1)[1], application)
        if target:
            inferred.append(target)
    elif lowered.startswith("outsystems-model://"):
        target = _legacy_target("outsystems", requested.split("://", 1)[1], application)
        if target:
            inferred.append(target)
    application["scan_targets"] = inferred
    return inferred


def update_target(target: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """Apply a narrow allow-list of mutable target settings."""
    if "enabled" in changes:
        if not isinstance(changes["enabled"], bool):
            raise ValueError("enabled must be true or false.")
        target["enabled"] = changes["enabled"]
    if "label" in changes:
        label = str(changes["label"] or "").strip()
        if not label or len(label) > 120:
            raise ValueError("Target label must contain 1 to 120 characters.")
        target["label"] = label
    if "schedule" in changes:
        schedule = str(changes["schedule"] or "").strip().lower()
        if schedule not in SCHEDULES:
            raise ValueError("schedule must be manual or daily.")
        if schedule == "daily" and target.get("type") not in {"url", "repository"}:
            raise ValueError("Daily scheduling is supported only for URL and GitHub repository targets.")
        target["schedule"] = schedule
    target["status"] = "paused" if not target.get("enabled", True) else (
        "pending" if target.get("status") == "paused" else target.get("status", "pending")
    )
    target["updated_at"] = _now()
    return target


def record_target_result(
    target: dict[str, Any],
    status: str,
    *,
    application_id: str = "",
    error: str = "",
    provenance: dict[str, Any] | None = None,
    actions_url: str = "",
) -> dict[str, Any]:
    """Record target status and immutable scan references; do not merge findings."""
    allowed = {"running", "completed", "partial", "failed", "unsupported", "paused"}
    if status not in allowed:
        raise ValueError("Unsupported target scan status.")
    completed_at = _now()
    result = {
        "application_id": application_id,
        "status": status,
        "completed_at": completed_at,
        "error": str(error or "")[:500],
        "actions_url": actions_url,
        "provenance": dict(provenance or {}),
    }
    target["status"] = status
    target["last_scan"] = result
    history = target.get("history") if isinstance(target.get("history"), list) else []
    history.append(result)
    target["history"] = history[-20:]
    target["updated_at"] = completed_at
    return result


def target_summary(targets: list[dict[str, Any]]) -> dict[str, Any]:
    """Calculate application-level status while retaining each target's independent state."""
    enabled = [target for target in targets if target.get("enabled", True)]
    statuses = [str(target.get("status") or "pending") for target in enabled]
    if not targets:
        status = "pending"
    elif not statuses:
        status = "paused"
    elif "running" in statuses:
        status = "running"
    elif all(item == "completed" for item in statuses):
        status = "completed"
    elif all(item in {"failed", "unsupported"} for item in statuses):
        status = "failed"
    elif any(item in {"partial", "failed", "unsupported"} for item in statuses):
        status = "partial"
    elif all(item == "paused" for item in statuses):
        status = "paused"
    else:
        status = "pending"
    return {
        "status": status,
        "target_count": len(targets),
        "enabled_targets": len(enabled),
        "completed_targets": sum(item == "completed" for item in statuses),
        "partial_targets": sum(item == "partial" for item in statuses),
        "failed_targets": sum(item in {"failed", "unsupported"} for item in statuses),
        "running_targets": sum(item == "running" for item in statuses),
    }



def link_repository_scan(
    repository: str,
    application_id: str,
    provenance: dict[str, Any] | None = None,
) -> int:
    """Attach a repository scan to matching hybrid-app targets without merging findings."""
    from backend.storage.scans import list_applications, load_application, save_application

    key = str(repository or "").strip().lower()
    if not key:
        return 0
    linked = 0
    for summary in list_applications():
        if str(summary.get("platform") or "").lower() != "hybrid":
            continue
        parent = load_application(str(summary.get("id") or ""))
        targets = hydrate_targets(parent)
        changed = False
        for target in targets:
            if (
                target.get("type") != "repository"
                or str(target.get("source") or "").lower() != key
            ):
                continue
            record_target_result(
                target,
                "completed",
                application_id=application_id,
                provenance=provenance or {"repository": repository},
            )
            changed = True
            linked += 1
        if changed:
            summary = target_summary(targets)
            parent["scan_targets"] = targets
            parent["status"] = summary["status"]
            parent["target_summary"] = summary
            parent["updated_at"] = _now()
            save_application(parent)
    return linked
