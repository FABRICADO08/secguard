"""Keep tickets and SecGuard finding workflows in step, in both directions."""

from __future__ import annotations

import logging
from dataclasses import dataclass
import threading
import time
from uuid import uuid4
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.config import settings
from backend.config.observability import current_request_id, record_background_job_event
from backend.portfolio import triage
from backend.portfolio.objectives import SEVERITY_RANK
from backend.portfolio.summary import finding_key
from backend.security import github_auth
from backend.storage import db, jobs as job_store, triage as triage_store
from backend.storage.scans import list_applications
from backend.tickets.providers import (
    DONE,
    OPEN,
    WONT_FIX,
    Draft,
    Provider,
    TicketError,
    active,
)

RESERVATION = timedelta(minutes=5)
RETRY_DELAYS = (30, 120, 480, 1800)
MAX_RETRIES = 5


class TicketPending(TicketError):
    """Another request is opening this finding's ticket right now."""

LOG = logging.getLogger(__name__)

FOOTER = (
    "Opened by SecGuard. Closing this ticket as not planned marks the finding as an accepted risk, "
    "and reopening it reopens the finding. When a later scan no longer detects the finding, "
    "SecGuard closes the ticket; if a closed ticket's finding is still detected, SecGuard reopens it."
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def actor(provider: Provider, ticket_id: str) -> str:
    return f"{provider.label} {ticket_id}"


def auto_threshold() -> int | None:
    """Lowest severity rank that opens a ticket after a scan, or None when tickets are opened by hand."""
    return SEVERITY_RANK.get(settings.TICKET_MIN_SEVERITY)


def finding_link(application: dict[str, Any], finding: dict[str, Any]) -> str:
    if not settings.PUBLIC_URL:
        return ""
    return (
        f"{settings.PUBLIC_URL}/finding-detail.html?application={application.get('id', '')}"
        f"&finding={finding.get('id', '')}"
    )


def draft(application: dict[str, Any], finding: dict[str, Any]) -> Draft:
    name = str(application.get("name") or "application")
    severity = str(finding.get("severity") or "").capitalize()
    lines = [
        f"Application: {name}",
        f"Severity: {severity}",
        f"Rule: {finding.get('rule_id', '')}",
        f"Location: {finding.get('location') or 'not recorded'}",
        "",
        str(finding.get("description") or ""),
    ]
    if finding.get("recommendation"):
        lines += ["", f"How to fix: {finding['recommendation']}"]
    link = finding_link(application, finding)
    if link:
        lines += ["", f"Details: {link}"]
    lines += ["", FOOTER]
    repository = github_auth.repository_name(application) if application.get("platform") == "Repository" else ""
    return Draft(
        title=f"[SecGuard] {severity}: {finding.get('title', '')} in {name}",
        body="\n".join(lines),
        repository=repository,
    )


def _reserve(previous: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    if previous.get("ticket"):
        return None, "exists"
    pending = str(previous.get("ticket_pending") or "")
    if pending and datetime.now(timezone.utc) - datetime.fromisoformat(pending) < RESERVATION:
        return None, "pending"
    return {**previous, "ticket_pending": _now()}, ""


def _release(previous: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    return {key: value for key, value in previous.items() if key != "ticket_pending"}, ""


def _with_ticket(ticket: dict[str, Any]):
    def change(previous: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        record = {key: value for key, value in previous.items() if key != "ticket_pending"}
        return {**record, "ticket": previous.get("ticket") or ticket}, ""

    return change


def _retry_allowed(ticket: dict[str, Any], force: bool = False) -> bool:
    failure = ticket.get("sync_error") or {}
    if force:
        return True
    if failure.get("dead_letter"):
        return False
    next_retry = str(failure.get("next_retry_at") or "")
    if not next_retry:
        return True
    try:
        return datetime.now(timezone.utc) >= datetime.fromisoformat(next_retry)
    except ValueError:
        return True


def _record_sync_failure(system: str, key: str, operation: str) -> bool:
    dead_lettered = False

    def change(previous: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        nonlocal dead_lettered
        ticket = previous.get("ticket")
        if not isinstance(ticket, dict):
            return None, ""
        old = ticket.get("sync_error") or {}
        attempts = int(old.get("attempts") or 0) + 1
        dead_lettered = attempts >= MAX_RETRIES
        delay = RETRY_DELAYS[min(attempts - 1, len(RETRY_DELAYS) - 1)]
        updated = dict(ticket)
        updated["sync_error"] = {
            "operation": operation,
            "attempts": attempts,
            "last_error": "provider_request_failed",
            "next_retry_at": "" if dead_lettered else (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat(),
            "dead_letter": dead_lettered,
        }
        return {**previous, "ticket": updated}, ""

    triage_store.update_record(system, key, change)
    return dead_lettered


def _clear_sync_error(system: str, key: str) -> None:
    def change(previous: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        ticket = previous.get("ticket")
        if not isinstance(ticket, dict) or "sync_error" not in ticket:
            return None, ""
        updated = dict(ticket)
        updated.pop("sync_error", None)
        return {**previous, "ticket": updated}, ""

    triage_store.update_record(system, key, change)


def open_ticket(application: dict[str, Any], finding: dict[str, Any]) -> dict[str, Any]:
    """The finding's ticket, opened in the configured tracker unless it already has one.

    The record is reserved first, so concurrent scans or clicks never open two tickets for one finding.
    """
    provider = active()
    if provider is None:
        raise TicketError("Ticket sync is not configured on this server.")
    system = triage.system_key(application)
    key = finding_key(finding)
    _, problem = triage_store.update_record(system, key, _reserve)
    if problem == "exists":
        return triage_store.load_system(system)[key]["ticket"]
    if problem == "pending":
        raise TicketPending("A ticket for this finding is already being opened.")
    try:
        created = provider.create(draft(application, finding))
    except Exception:
        triage_store.update_record(system, key, _release)
        raise
    ticket = {"provider": provider.name, "id": created.id, "url": created.url, "state": OPEN, "synced_at": _now()}
    record, _ = triage_store.update_record(system, key, _with_ticket(ticket))
    return (record or {}).get("ticket") or ticket


def desired_state(status: str) -> str:
    return WONT_FIX if status in triage.NEEDS_REASON else OPEN


def needs_push(status: str, state: str) -> bool:
    """Whether the ticket lags the workflow; a ticket closed as done stays closed until a scan disagrees."""
    target = desired_state(status)
    return target != state and not (target == OPEN and state == DONE)


def _store_state(
    system: str,
    key: str,
    state: str,
    update: dict[str, str] | None = None,
    by: str = "",
    ticket_updates: dict[str, str] | None = None,
) -> None:
    def change(previous: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        if not previous.get("ticket"):
            return None, ""
        record = dict(triage.apply_update(previous, update, by)) if update else dict(previous)
        ticket = {key: value for key, value in previous["ticket"].items() if key != "sync_error"}
        record["ticket"] = {**ticket, "state": state, "synced_at": _now(), **(ticket_updates or {})}
        return record, ""

    triage_store.update_record(system, key, change)


def push(system: str, key: str, record: dict[str, Any], by: str) -> str:
    """Move the ticket after someone changed the finding in SecGuard; an error message or ""."""
    ticket = record.get("ticket") or {}
    provider = active()
    if not ticket or provider is None or ticket.get("provider") != provider.name:
        return ""
    status = str(record.get("status") or triage.OPEN)
    if not needs_push(status, str(ticket.get("state"))):
        return ""
    target = desired_state(status)
    label = status.replace("_", " ")
    comment = f"SecGuard: {by} set this finding to {label}."
    if record.get("reason"):
        comment += f" Reason: {record['reason']}"
    try:
        provider.set_state(str(ticket["id"]), target, comment)
    except TicketError:
        _record_sync_failure(system, key, "push")
        LOG.warning("Could not update %s (provider request failed).", actor(provider, str(ticket.get("id"))))
        return f"The {provider.label} could not be updated. Retry is scheduled; use Sync now if it becomes stuck."
    _store_state(system, key, target)
    return ""


def remote_update(record: dict[str, Any], state: str, by: str) -> dict[str, str] | None:
    """The SecGuard change a tracker state implies, or None. A completed ticket waits for the next scan."""
    status = str(record.get("status") or triage.OPEN)
    if state == WONT_FIX and status in triage.ACTIVE:
        return {"status": triage.ACCEPTED_RISK, "reason": f"Closed as not planned in {by}."}
    if state == OPEN and status in triage.NEEDS_REASON:
        return {"status": triage.OPEN, "reason": ""}
    return None


def apply_remote(
    system: str,
    key: str,
    record: dict[str, Any],
    state: str,
    provider: Provider,
    ticket_updates: dict[str, str] | None = None,
) -> bool:
    """Record a tracker state; identical states clear retry errors without adding history."""
    ticket = record.get("ticket") or {}
    if state == ticket.get("state"):
        _store_state(system, key, state, ticket_updates=ticket_updates)
        return False
    by = actor(provider, str(ticket.get("id")))
    update = remote_update(record, state, by)
    _store_state(system, key, state, update, by, ticket_updates)
    return update is not None


def latest_application_id(system: str) -> str:
    """The newest scan of a system; only it may close or reopen tickets."""
    newest: dict[str, Any] = {}
    for summary in list_applications():
        if triage.system_key(summary) == system and str(summary.get("updated_at") or "") >= str(
            newest.get("updated_at") or ""
        ):
            newest = summary
    return str(newest.get("id") or "")


def _pull(system: str, records: dict[str, dict[str, Any]], provider: Provider, result: dict[str, int], force: bool = False) -> None:
    for key, record in records.items():
        ticket = record.get("ticket") or {}
        if ticket.get("provider") != provider.name or not _retry_allowed(ticket, force):
            continue
        try:
            state = provider.state(str(ticket["id"]))
        except TicketError:
            if _record_sync_failure(system, key, "pull"):
                result["dead_lettered"] += 1
            LOG.warning("Could not read %s (provider request failed).", actor(provider, str(ticket.get("id"))))
            result["errors"] += 1
            continue
        result["updated"] += apply_remote(system, key, record, state, provider)


def _retry_push_eligible(record: dict[str, Any], provider: Provider, force: bool) -> bool:
    ticket = record.get("ticket") or {}
    status = str(record.get("status") or triage.OPEN)
    return (
        ticket.get("provider") == provider.name
        and needs_push(status, str(ticket.get("state")))
        and _retry_allowed(ticket, force)
    )


def _record_retry_push_result(system: str, key: str, result: dict[str, int]) -> None:
    ticket = triage_store.load_system(system).get(key, {}).get("ticket") or {}
    if (ticket.get("sync_error") or {}).get("dead_letter"):
        result["dead_lettered"] += 1
    result["errors"] += 1


def _retry_push_one(
    system: str, key: str, record: dict[str, Any], provider: Provider, result: dict[str, int], force: bool
) -> None:
    if not _retry_push_eligible(record, provider, force):
        return
    error = push(system, key, record, str(record.get("updated_by") or "SecGuard"))
    if error:
        _record_retry_push_result(system, key, result)
    else:
        result["updated"] += 1


def _retry_pushes(
    system: str, records: dict[str, dict[str, Any]], provider: Provider, result: dict[str, int], force: bool = False
) -> None:
    """Push workflow changes whose ticket update failed earlier."""
    for key, record in records.items():
        _retry_push_one(system, key, record, provider, result, force)


def _wants_ticket(finding: dict[str, Any], records: dict[str, dict[str, Any]], minimum: int) -> bool:
    record = records.get(finding_key(finding)) or {}
    if record.get("ticket") or (record.get("status") or triage.OPEN) not in triage.ACTIVE:
        return False
    return SEVERITY_RANK.get(str(finding.get("severity")), 0) >= minimum


def _open_missing(application: dict[str, Any], findings: list[dict[str, Any]], records, result) -> None:
    minimum = auto_threshold()
    if minimum is None:
        return
    for finding in (item for item in findings if _wants_ticket(item, records, minimum)):
        try:
            open_ticket(application, finding)
            result["opened"] += 1
        except TicketPending:
            continue
        except TicketError:
            LOG.warning("Could not open a ticket for %s", finding_key(finding), exc_info=True)
            result["errors"] += 1


def _scan_target(detected: bool, record: dict[str, Any]) -> tuple[str, str] | None:
    """Where the newest scan moves a ticket: closed when the finding is gone, reopened when it is back."""
    state = (record.get("ticket") or {}).get("state")
    if not detected and state == OPEN:
        return DONE, "SecGuard: the latest scan no longer detects this finding."
    if detected and state == DONE and (record.get("status") or triage.OPEN) in triage.ACTIVE:
        return OPEN, "SecGuard: the latest scan still detects this finding."
    return None


@dataclass
class ScanSyncContext:
    system: str
    detected: set[str]
    provider: Provider
    result: dict[str, int]
    force: bool


def _follow_scan_record(key: str, record: dict[str, Any], context: ScanSyncContext) -> None:
    ticket = record.get("ticket") or {}
    if ticket.get("provider") != context.provider.name:
        return
    move = _scan_target(key in context.detected, record)
    if move is None or not _retry_allowed(ticket, context.force):
        return
    try:
        context.provider.set_state(str(ticket["id"]), move[0], move[1])
    except TicketError:
        if _record_sync_failure(context.system, key, "scan_push"):
            context.result["dead_lettered"] += 1
        LOG.warning("Could not update %s (provider request failed).", actor(context.provider, str(ticket.get("id"))))
        context.result["errors"] += 1
        return
    _store_state(context.system, key, move[0])
    context.result["closed" if move[0] == DONE else "reopened"] += 1


def _follow_scan(
    system: str, findings: list[dict[str, Any]], records: dict[str, dict[str, Any]],
    provider: Provider, result: dict[str, int], force: bool = False,
) -> None:
    context = ScanSyncContext(
        system, {finding_key(finding) for finding in findings}, provider, result, force
    )
    for key, record in records.items():
        _follow_scan_record(key, record, context)


def sync_application(
    application: dict[str, Any],
    findings: list[dict[str, Any]],
    force: bool = False,
) -> dict[str, int]:
    """Read and sync tickets; manual resync can bypass retry backoff and dead-letter state."""
    result = {"updated": 0, "opened": 0, "closed": 0, "reopened": 0, "errors": 0, "dead_lettered": 0}
    provider = active()
    if provider is None:
        return result
    system = triage.system_key(application)
    records = triage_store.load_system(system)
    if force:
        for key, record in records.items():
            if (record.get("ticket") or {}).get("sync_error"):
                _clear_sync_error(system, key)
    _pull(system, triage_store.load_system(system), provider, result, force)
    _retry_pushes(system, triage_store.load_system(system), provider, result, force)
    if latest_application_id(system) != application.get("id"):
        return result
    _open_missing(application, findings, triage_store.load_system(system), result)
    _follow_scan(system, findings, triage_store.load_system(system), provider, result, force)
    return result


def _run_background_sync(
    application: dict[str, Any],
    findings: list[dict[str, Any]],
    job_id: str,
    origin_request_id: str,
) -> None:
    started = time.perf_counter()
    context = {
        "job_id": job_id,
        "job_type": "ticket_sync",
        "origin_request_id": origin_request_id,
    }
    record_background_job_event("ticket_sync", "started")
    LOG.info("Background job started.", extra={**context, "job_status": "running"})
    try:
        result = sync_application(application, findings)
        outcome = "partial" if result.get("errors", 0) or result.get("dead_lettered", 0) else "completed"
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        record_background_job_event("ticket_sync", outcome, duration_ms)
        LOG.info(
            "Background job finished.",
            extra={**context, "job_status": outcome, "duration_ms": duration_ms},
        )
    except Exception as error:
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        record_background_job_event("ticket_sync", "failed", duration_ms)
        LOG.error(
            "Background job failed (%s).",
            type(error).__name__,
            extra={**context, "job_status": "failed", "duration_ms": duration_ms},
        )


def sync_in_background(application: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    if active() is None:
        return
    origin_request_id = current_request_id()
    if db.use_database():
        application_id = str(application.get("id") or "")
        if not application_id:
            LOG.error("Background ticket sync was not queued because the application ID is missing.")
            return
        try:
            job = job_store.enqueue(
                "ticket_sync",
                triage.system_key(application),
                f"ticket-sync:{application_id}",
                {"application_id": application_id, "origin_request_id": origin_request_id},
                max_attempts=5,
            )
        except Exception as error:
            LOG.error("Background ticket sync could not be queued (%s).", type(error).__name__)
            return
        context = {
            "job_id": job["id"],
            "job_type": "ticket_sync",
            "origin_request_id": origin_request_id,
        }
        record_background_job_event(
            "ticket_sync", "queued", job_id=job["id"], origin_request_id=origin_request_id
        )
        LOG.info("Background job queued.", extra={**context, "job_status": "queued"})
        return

    job_id = uuid4().hex
    threading.Thread(
        target=_run_background_sync,
        args=(application, findings, job_id, origin_request_id),
        daemon=True,
    ).start()


def _github_state(issue: dict[str, Any]) -> str:
    if issue.get("state") != "closed":
        return OPEN
    return WONT_FIX if issue.get("state_reason") in ("not_planned", "duplicate") else DONE


def _ticket_record(system: str, ticket_id: str) -> tuple[str, dict[str, Any]] | None:
    for key, record in triage_store.load_system(system).items():
        ticket = record.get("ticket") or {}
        if ticket.get("provider") == "github" and str(ticket.get("id", "")).lower() == ticket_id.lower():
            return key, record
    return None


def _webhook_is_stale(ticket: dict[str, Any], issue: dict[str, Any], delivery_id: str) -> bool:
    if delivery_id and ticket.get("last_webhook_delivery_id") == delivery_id:
        return True
    updated_at = str(issue.get("updated_at") or "")
    previous_at = str(ticket.get("last_webhook_updated_at") or "")
    if not updated_at or not previous_at:
        return False
    try:
        incoming = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
        previous = datetime.fromisoformat(previous_at.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return False
    return incoming <= previous


def _webhook_metadata(issue: dict[str, Any], delivery_id: str) -> dict[str, str]:
    metadata = {}
    if delivery_id:
        metadata["last_webhook_delivery_id"] = delivery_id
    updated_at = str(issue.get("updated_at") or "")
    if updated_at:
        metadata["last_webhook_updated_at"] = updated_at
    return metadata


def _github_webhook_context(payload: dict[str, Any]):
    provider = active()
    issue = payload.get("issue") or {}
    repository = str((payload.get("repository") or {}).get("full_name") or "")
    if provider is None or provider.name != "github" or not repository or "number" not in issue:
        return None
    system = f"github:{repository.lower()}"
    found = _ticket_record(system, f"{repository}#{issue['number']}")
    return (provider, issue, system, found) if found else None


def apply_github_event(payload: dict[str, Any], delivery_id: str = "") -> bool:
    """Apply an idempotent, ordered GitHub issues webhook for a SecGuard ticket."""
    context = _github_webhook_context(payload)
    if context is None:
        return False
    provider, issue, system, found = context
    ticket = found[1].get("ticket") or {}
    if _webhook_is_stale(ticket, issue, delivery_id):
        return True
    metadata = _webhook_metadata(issue, delivery_id)
    apply_remote(system, found[0], found[1], _github_state(issue), provider, metadata)
    return True
