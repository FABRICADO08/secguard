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
_LEGACY_STATUSES = {
    "analyzed": "completed",
    "analysis_completed": "completed",
    "partial": "partial",
    "certificate_rejected": "partial",
    "failed": "failed",
    "unsupported": "failed",
    "invalid_export": "failed",
}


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
    valid = parts.scheme in {"http", "https"} and bool(parts.hostname)
    has_credentials = parts.username is not None or parts.password is not None
    if not valid or has_credentials:
        raise ValueError("URL targets must be public HTTP or HTTPS URLs without embedded credentials.")
    return redact_url(source)


def _model_source(value: str, target_type: str) -> str:
    source = str(value or "").strip().replace("\\", "/").rsplit("/", 1)[-1]
    safe = "".join(char for char in source if char.isprintable() and char not in "<>\"'&")
    return (safe or f"{target_type}-model")[:128]


def _canonical_source(kind: str, source: str) -> str:
    handlers = {
        "url": _url_source,
        "repository": _repository_source,
        "mendix": _model_source,
        "outsystems": _model_source,
    }
    handler = handlers[kind]
    return handler(source, kind) if kind in {"mendix", "outsystems"} else handler(source)


def _target_label(kind: str, canonical: str, label: str) -> str:
    default = canonical if kind in {"url", "repository"} else f"{kind.title()} · {canonical}"
    return str(label or default).strip()[:120] or default


def create_target(
    target_type: str,
    source: str,
    label: str = "",
) -> dict[str, Any]:
    """Create a validated target record without storing uploaded source contents."""
    kind = str(target_type or "").strip().lower()
    if kind not in TARGET_TYPES:
        raise ValueError("Target type must be url, repository, mendix or outsystems.")
    canonical = _canonical_source(kind, source)
    now = _now()
    return {
        "id": _target_id(kind, canonical),
        "type": kind,
        "label": _target_label(kind, canonical, label),
        "source": canonical,
        "enabled": True,
        "schedule": "daily" if kind in {"url", "repository"} else "manual",
        "status": "pending",
        "created_at": now,
        "updated_at": now,
        "last_scan": None,
        "history": [],
    }


def _legacy_status(application: dict[str, Any]) -> str:
    return _LEGACY_STATUSES.get(str(application.get("status") or ""), "pending")


def _legacy_target_record(target: dict[str, Any], application: dict[str, Any]) -> dict[str, Any]:
    created = str(application.get("created_at") or target["created_at"])
    updated = str(application.get("updated_at") or target["updated_at"])
    status = _legacy_status(application)
    target.update({
        "status": status,
        "created_at": created,
        "updated_at": updated,
        "last_scan": {
            "application_id": str(application.get("id") or ""),
            "status": status,
            "completed_at": updated,
            "provenance": _legacy_provenance(application),
        },
    })
    return target


def _legacy_target(
    kind: str,
    source: str,
    application: dict[str, Any],
) -> dict[str, Any] | None:
    try:
        target = create_target(kind, source, str(application.get("name") or ""))
    except ValueError:
        return None
    return _legacy_target_record(target, application)


def _legacy_provenance(application: dict[str, Any]) -> dict[str, Any]:
    repository = application.get("repository")
    repository = repository if isinstance(repository, dict) else {}
    report_repository = repository.get("repository")
    report_repository = report_repository if isinstance(report_repository, dict) else {}
    scan = repository.get("scan")
    scan = scan if isinstance(scan, dict) else {}
    model = application.get("model")
    model = model if isinstance(model, dict) else {}
    return {
        "repository": str(report_repository.get("name") or ""),
        "commit": str(scan.get("commit") or ""),
        "ref": str(scan.get("ref") or ""),
        "model_version": str(model.get("studio_pro_version") or ""),
    }


def _stored_targets(application: dict[str, Any]) -> list[dict[str, Any]] | None:
    if "scan_targets" not in application:
        return None
    current = application.get("scan_targets")
    if not isinstance(current, list):
        return None
    return [item for item in current if isinstance(item, dict)]


def _legacy_repository_target(application: dict[str, Any]) -> list[dict[str, Any]]:
    repository = application.get("repository")
    repository = repository if isinstance(repository, dict) else {}
    detail = repository.get("repository")
    detail = detail if isinstance(detail, dict) else {}
    name = str(detail.get("name") or "")
    is_repository = str(application.get("platform") or "").lower() == "repository"
    if not name or not is_repository and not name:
        return []
    target = _legacy_target("repository", name, application)
    return [target] if target else []


def _legacy_request_target(application: dict[str, Any]) -> list[dict[str, Any]]:
    requested = str(application.get("requested_url") or "")
    lowered = requested.lower()
    kind = ""
    source = requested
    if lowered.startswith(("http://", "https://")):
        kind = "url"
    elif "://" in lowered:
        scheme = lowered.split("://", 1)[0]
        kind = {"mendix-model": "mendix", "outsystems-model": "outsystems"}.get(scheme, "")
        source = requested.split("://", 1)[1]
    if not kind:
        return []
    target = _legacy_target(kind, source, application)
    return [target] if target else []


def hydrate_targets(application: dict[str, Any]) -> list[dict[str, Any]]:
    """Hydrate legacy targets once while preserving intentional empty collections."""
    stored = _stored_targets(application)
    initialized = application.get("scan_targets_initialized") is True
    if stored is not None and (initialized or stored):
        application["scan_targets_initialized"] = True
        return stored
    inferred = _legacy_repository_target(application) + _legacy_request_target(application)
    application["scan_targets"] = inferred
    application["scan_targets_initialized"] = True
    return inferred


def _set_enabled(target: dict[str, Any], value: Any) -> None:
    if not isinstance(value, bool):
        raise ValueError("enabled must be true or false.")
    target["enabled"] = value


def _set_label(target: dict[str, Any], value: Any) -> None:
    label = str(value or "").strip()
    if not label or len(label) > 120:
        raise ValueError("Target label must contain 1 to 120 characters.")
    target["label"] = label


def _set_schedule(target: dict[str, Any], value: Any) -> None:
    schedule = str(value or "").strip().lower()
    if schedule not in SCHEDULES:
        raise ValueError("schedule must be manual or daily.")
    scheduled_types = {"url", "repository"}
    if schedule == "daily" and target.get("type") not in scheduled_types:
        raise ValueError("Daily scheduling is supported only for URL and GitHub repository targets.")
    target["schedule"] = schedule


def _refresh_target_status(target: dict[str, Any]) -> None:
    if not target.get("enabled", True):
        target["status"] = "paused"
    elif target.get("status") == "paused":
        target["status"] = "pending"


def update_target(target: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """Apply a narrow allow-list of mutable target settings."""
    handlers = {"enabled": _set_enabled, "label": _set_label, "schedule": _set_schedule}
    for key, handler in handlers.items():
        if key in changes:
            handler(target, changes[key])
    _refresh_target_status(target)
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


def _summary_status(targets: list[dict[str, Any]], statuses: list[str]) -> str:
    if not targets:
        return "pending"
    if not statuses:
        return "paused"
    if "running" in statuses:
        return "running"
    unique = set(statuses)
    if unique == {"completed"}:
        return "completed"
    if unique.issubset({"failed", "unsupported"}):
        return "failed"
    if unique.intersection({"partial", "failed", "unsupported"}):
        return "partial"
    return "pending"


def _summary_counts(statuses: list[str]) -> dict[str, int]:
    return {
        "completed_targets": statuses.count("completed"),
        "partial_targets": statuses.count("partial"),
        "failed_targets": sum(item in {"failed", "unsupported"} for item in statuses),
        "running_targets": statuses.count("running"),
    }


def target_summary(targets: list[dict[str, Any]]) -> dict[str, Any]:
    """Calculate application-level status while retaining each target's independent state."""
    enabled = [target for target in targets if target.get("enabled", True)]
    statuses = [str(target.get("status") or "pending") for target in enabled]
    return {
        "status": _summary_status(targets, statuses),
        "target_count": len(targets),
        "enabled_targets": len(enabled),
        **_summary_counts(statuses),
    }


def _repository_target_matches(target: dict[str, Any], repository_key: str) -> bool:
    return (
        target.get("type") == "repository"
        and str(target.get("source") or "").lower() == repository_key
    )


def _update_parent_repository_targets(
    parent: dict[str, Any],
    repository_key: str,
    application_id: str,
    provenance: dict[str, Any],
) -> int:
    targets = hydrate_targets(parent)
    matching = [item for item in targets if _repository_target_matches(item, repository_key)]
    for target in matching:
        target_provenance = {
            **provenance,
            "target_id": target["id"],
            "target_type": "repository",
            "source": target["source"],
        }
        record_target_result(
            target,
            "partial" if provenance.get("scan_status") == "partial" else "completed",
            application_id=application_id,
            provenance=target_provenance,
        )
    if matching:
        summary = target_summary(targets)
        parent["scan_targets"] = targets
        parent["status"] = summary["status"]
        parent["target_summary"] = summary
        parent["updated_at"] = _now()
    return len(matching)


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
    details = provenance or {"repository": repository}
    linked = 0
    for summary in list_applications():
        if str(summary.get("platform") or "").lower() != "hybrid":
            continue
        parent = load_application(str(summary.get("id") or ""))
        count = _update_parent_repository_targets(parent, key, application_id, details)
        if count:
            save_application(parent)
            linked += count
    return linked
