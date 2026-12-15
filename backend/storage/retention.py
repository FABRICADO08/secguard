"""Delete scans older than the retention window, always keeping each system's newest scan."""

from __future__ import annotations

import argparse
import json
import logging
import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from backend.config import settings
from backend.storage import audit, privacy, scans, sessions


def _system(application: dict[str, Any]) -> str:
    key = application.get("repository") or application.get("url") or application.get("requested_url")
    return str(key or application.get("id") or "").lower()


def _stamp(application: dict[str, Any]) -> str:
    return str(application.get("updated_at") or application.get("created_at") or "")


def expired(applications: list[dict[str, Any]], cutoff: str) -> list[str]:
    """IDs of scans last updated before ``cutoff`` that are not their system's newest."""
    newest: dict[str, str] = {}
    for application in sorted(applications, key=_stamp, reverse=True):
        newest.setdefault(_system(application), str(application.get("id")))

    kept = set(newest.values())
    return [
        str(application["id"])
        for application in applications
        if str(application.get("id")) not in kept and _stamp(application) and _stamp(application) < cutoff
    ]


def policy() -> dict[str, Any]:
    """Return the effective scan-retention policy for an administrator."""
    raw_days = os.environ.get("SECGUARD_SCAN_RETENTION_DAYS")
    try:
        configured_days = int(raw_days) if raw_days is not None else int(settings.SCAN_RETENTION_DAYS)
        valid = configured_days >= 0
    except (TypeError, ValueError):
        configured_days = 0
        valid = False
    effective_days = configured_days if valid else 0
    error = None if valid else "SECGUARD_SCAN_RETENTION_DAYS must be an integer greater than or equal to zero."
    return {
        "scan_retention_days": effective_days,
        "enabled": effective_days > 0,
        "configuration_valid": valid,
        "configuration_error": error,
        "default_days": 0,
        "newest_scan_per_system_preserved": True,
        "findings_deleted_with_expired_scan": True,
        "dry_run_supported": True,
        "expired_sessions_pruned_with_scheduled_run": True,
        "audit_action": "retention.prune",
    }


def _prune_candidates(
    candidates: list[str], dry_run: bool
) -> tuple[list[str], list[str], list[dict[str, str]]]:
    deleted: list[str] = []
    held: list[str] = []
    failed: list[dict[str, str]] = []
    for application_id in candidates:
        # Serialize the hold check and deletion so a concurrent legal-hold
        # creation cannot race a retention cleanup. A single broken record
        # must not prevent later candidates from being processed.
        try:
            with privacy.application_lock(application_id):
                if privacy.active_hold(application_id):
                    held.append(application_id)
                    continue
                if dry_run:
                    deleted.append(application_id)
                elif scans.delete_application(application_id):
                    deleted.append(application_id)
                else:
                    failed.append({"application_id": application_id, "error": "DeletionNotConfirmed"})
        except Exception as error:  # noqa: BLE001 - retain per-record failure and continue
            failed.append({"application_id": application_id, "error": type(error).__name__})
    return deleted, held, failed


def _record_prune_audit(days: int, dry_run: bool, counts: dict[str, int],
                        now: datetime) -> None:
    # Record CLI and scheduled-worker executions as well as API operations.
    failed_count = counts["failed_count"]
    audit.record({
        "at": now.timestamp(),
        "actor": "system:retention",
        "action": "retention.prune",
        "target": "scan-history",
        "method": "SYSTEM",
        "path": "retention.prune",
        "status": 207 if (failed_count or counts.get("session_cleanup_error")) and not dry_run else 200,
        "outcome": "preview" if dry_run else "partial" if (failed_count or counts.get("session_cleanup_error")) else "disabled" if days <= 0 else "success",
        "address": "",
        "request_id": uuid.uuid4().hex,
        "metadata": {"retention_days": days, "dry_run": dry_run, **counts},
    })


def _cleanup_sessions(dry_run: bool) -> tuple[int, str | None]:
    if dry_run:
        return 0, None
    try:
        return sessions.prune_expired(), None
    except Exception as error:  # noqa: BLE001 - report without hiding scan cleanup
        return 0, type(error).__name__


def _disabled_result(days: int, dry_run: bool, now: datetime,
                     deleted_sessions: int, session_error: str | None) -> dict[str, Any]:
    counts = {
        "candidate_count": 0, "deleted_count": 0, "held_count": 0,
        "failed_count": 0, "expired_sessions_deleted": deleted_sessions,
        "session_cleanup_error": session_error,
    }
    _record_prune_audit(days, dry_run, counts, now)
    return {
        "status": "partial" if session_error else "disabled",
        "days": days, "cutoff": None, "dry_run": dry_run,
        "candidate_count": 0, "deleted": [], "held": [], "failed": [],
        "expired_sessions_deleted": deleted_sessions,
        "session_cleanup_error": session_error,
    }


def _enabled_result(days: int, dry_run: bool, now: datetime,
                    deleted_sessions: int, session_error: str | None) -> dict[str, Any]:
    cutoff = (now - timedelta(days=days)).isoformat()
    candidates = expired(scans.list_applications(), cutoff)
    deleted, held, failed = _prune_candidates(candidates, dry_run)
    _record_prune_audit(days, dry_run, {
        "candidate_count": len(candidates),
        "deleted_count": 0 if dry_run else len(deleted),
        "held_count": len(held), "failed_count": len(failed),
        "expired_sessions_deleted": deleted_sessions,
        "session_cleanup_error": session_error,
    }, now)
    return {
        "status": "partial" if failed or session_error else "completed",
        "days": days, "cutoff": cutoff, "dry_run": dry_run,
        "candidate_count": len(candidates), "deleted": deleted,
        "held": held, "failed": failed,
        "expired_sessions_deleted": deleted_sessions,
        "session_cleanup_error": session_error,
    }


def _queue_retention_alert(result: dict[str, Any]) -> None:
    if result.get("status") != "partial":
        return
    try:
        from backend.notifications.alerts import notify_retention_failure

        notify_retention_failure(result)
    except Exception as error:  # noqa: BLE001 - notification failure must not hide retention outcome
        logging.getLogger(__name__).warning(
            "Could not enqueue retention failure notification (%s).", type(error).__name__
        )


def prune(days: int | None = None, dry_run: bool = False, now: datetime | None = None) -> dict[str, Any]:
    """Prune expired scan records and purge expired sessions during scheduled runs."""
    effective_days = settings.SCAN_RETENTION_DAYS if days is None else days
    current = now or datetime.now(UTC)
    deleted_sessions, session_error = _cleanup_sessions(dry_run)
    if effective_days <= 0:
        result = _disabled_result(effective_days, dry_run, current, deleted_sessions, session_error)
    else:
        result = _enabled_result(effective_days, dry_run, current, deleted_sessions, session_error)
    _queue_retention_alert(result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=None, help="Retention window (default SECGUARD_SCAN_RETENTION_DAYS)")
    parser.add_argument("--dry-run", action="store_true", help="List the scans that would be deleted")
    arguments = parser.parse_args(argv)
    print(json.dumps(prune(arguments.days, arguments.dry_run), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
