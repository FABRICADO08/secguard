"""Finding workflow and lifecycle: status, ownership, review dates and audit trails."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

from backend.portfolio.summary import finding_key, lineage_key

OPEN = "open"
IN_PROGRESS = "in_progress"
FALSE_POSITIVE = "false_positive"
ACCEPTED_RISK = "accepted_risk"
STATUSES = (OPEN, IN_PROGRESS, FALSE_POSITIVE, ACCEPTED_RISK)
ACTIVE = frozenset({OPEN, IN_PROGRESS})
NEEDS_REASON = frozenset({FALSE_POSITIVE, ACCEPTED_RISK})

SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}
ACCEPTED_RISK_REVIEW_DAYS = 90

MAX_TEXT = 500
MAX_OWNER = 100
MAX_HISTORY = 200
FIELDS = ("status", "owner", "due_date", "reason", "review_date")


def system_key(application: dict[str, Any]) -> str:
    """Decisions follow the system, so a rename or a new scan keeps them."""
    if application.get("platform") == "Repository":
        repository = application.get("repository")
        if isinstance(repository, dict):
            repository = (repository.get("repository") or {}).get("name")
        if repository:
            return f"github:{str(repository).lower()}"
    return lineage_key(application)


def _detected(finding: dict[str, Any]) -> date | None:
    try:
        return datetime.fromisoformat(str(finding.get("detected_at") or "")).date()
    except (TypeError, ValueError):
        return None


def sla_due(finding: dict[str, Any]) -> str:
    days = SLA_DAYS.get(str(finding.get("severity") or "").lower())
    detected = _detected(finding)
    if days is None or detected is None:
        return ""
    return (detected + timedelta(days=days)).isoformat()


def _review_due(record: dict[str, Any]) -> str:
    """Explicit review date, or a 90-day compatibility deadline for legacy records."""
    review_date = str(record.get("review_date") or "")
    if review_date:
        return review_date
    if record.get("status") == ACCEPTED_RISK:
        try:
            updated = datetime.fromisoformat(str(record.get("updated_at") or ""))
            return (updated.date() + timedelta(days=ACCEPTED_RISK_REVIEW_DAYS)).isoformat()
        except (TypeError, ValueError):
            # Without a trustworthy acceptance timestamp, require immediate review.
            return "1970-01-01"
    return ""


def _overdue(due: str, status: str, today: date) -> bool:
    return bool(due) and status in ACTIVE and due < today.isoformat()


def _review_payload(record: dict[str, Any], status: str, today: date) -> dict[str, Any]:
    review_due = _review_due(record)
    return {
        "review_date": review_due,
        "review_overdue": bool(status == ACCEPTED_RISK and review_due and review_due < today.isoformat()),
    }


def _lifecycle_payload(finding: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": record.get("lifecycle_status") or "untracked",
        "first_seen": record.get("first_seen") or finding.get("detected_at") or "",
        "last_seen": record.get("last_seen") or finding.get("detected_at") or "",
        "resolved_at": record.get("resolved_at") or "",
        "scan_count": int(record.get("scan_count") or 0),
        "history": record.get("lifecycle_history") or [],
    }


def workflow(finding: dict[str, Any], record: dict[str, Any] | None, today: date) -> dict[str, Any]:
    record = record or {}
    status = record.get("status") or OPEN
    deadline = sla_due(finding)
    due = record.get("due_date") or deadline
    return {
        "status": status,
        "due_date": due,
        "sla_due_date": deadline,
        "overdue": _overdue(due, status, today),
        **_review_payload(record, status, today),
        "history": record.get("history") or [],
        "lifecycle": _lifecycle_payload(finding, record),
        "ticket": record.get("ticket"),
        **{field: record.get(field) or "" for field in ("owner", "reason", "updated_at", "updated_by")},
    }

def annotate(
    findings: list[dict[str, Any]],
    records: dict[str, dict[str, Any]],
    today: date | None = None,
) -> list[dict[str, Any]]:
    today = today or datetime.now(timezone.utc).date()
    return [
        {**finding, "workflow": workflow(finding, records.get(finding_key(finding)), today)}
        for finding in findings
    ]


def _text(value: object, field: str, limit: int) -> tuple[str, str]:
    if not isinstance(value, str):
        return "", f"'{field}' must be text."
    value = " ".join(value.split())
    if len(value) > limit:
        return "", f"'{field}' can have at most {limit} characters."
    return value, ""


def _due_date(value: object, field: str = "due_date") -> tuple[str, str]:
    text, problem = _text(value, field, 10)
    if text and not problem:
        try:
            date.fromisoformat(text)
        except ValueError:
            return "", f"'{field}' must be a date like 2026-12-31."
    return text, problem


def _field_value(field: str, value: object) -> tuple[str, str]:
    if field == "status":
        if value in STATUSES:
            return str(value), ""
        return "", f"'status' must be one of: {', '.join(STATUSES)}."
    if field in {"due_date", "review_date"}:
        return _due_date(value, field)
    return _text(value, field, MAX_OWNER if field == "owner" else MAX_TEXT)


def _validated_fields(payload: dict[str, Any], previous: dict[str, Any]) -> tuple[dict[str, str], str]:
    merged = {field: str(previous.get(field) or "") for field in FIELDS}
    merged["status"] = merged["status"] or OPEN
    for field in FIELDS:
        if field in payload:
            merged[field], problem = _field_value(field, payload[field])
            if problem:
                return {}, problem
    if merged["status"] in NEEDS_REASON and not merged["reason"]:
        return {}, "Give a reason when marking a finding as a false positive or an accepted risk."
    return merged, ""


def _apply_review_policy(update: dict[str, str]) -> dict[str, str]:
    if update["status"] == ACCEPTED_RISK and not update["review_date"]:
        update["review_date"] = (
            datetime.now(timezone.utc).date() + timedelta(days=ACCEPTED_RISK_REVIEW_DAYS)
        ).isoformat()
    if update["status"] != ACCEPTED_RISK:
        update["review_date"] = ""
    return update


def clean_update(payload: object, previous: dict[str, Any]) -> tuple[dict[str, str], str]:
    """Validate a workflow update; omitted fields keep their previous value."""
    if not isinstance(payload, dict):
        return {}, "Send the workflow change as a JSON object."
    update, problem = _validated_fields(payload, previous)
    if problem:
        return {}, problem
    return _apply_review_policy(update), ""

def apply_update(
    previous: dict[str, Any],
    update: dict[str, str],
    actor: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """New record with an audit entry listing what changed, by whom and when."""
    moment = (now or datetime.now(timezone.utc)).isoformat()
    changes = {
        field: {"from": str(previous.get(field) or (OPEN if field == "status" else "")), "to": value}
        for field, value in update.items()
        if str(previous.get(field) or (OPEN if field == "status" else "")) != value
    }
    if not changes:
        return previous
    history = list(previous.get("history") or [])
    history = (history + [{"at": moment, "by": actor, "changes": changes}])[-MAX_HISTORY:]
    return {**previous, **update, "updated_at": moment, "updated_by": actor, "history": history}
