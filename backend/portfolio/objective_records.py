"""Governed portfolio and system objectives with deterministic progress and gates."""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from backend.portfolio.objectives import CATALOGUE, gate

MAX_AGE_DAYS = 30
MAX_HISTORY = 50
_NAME_LIMIT = 120
_OWNER_LIMIT = 80
_DESCRIPTION_LIMIT = 500
_COMPLETE_STATUSES = frozenset({"complete", "completed", "analyzed", "analysed"})
_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _utc_now(now: datetime | None = None) -> datetime:
    value = now or datetime.now(timezone.utc)
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def _event(action: str, actor: str, at: datetime, before: dict | None, after: dict) -> dict[str, Any]:
    fields = ("name", "description", "metric", "target", "scope", "application_id", "system_key", "owner", "due_date", "status")
    def selected(value):
        return {key: value.get(key) for key in fields if value and value.get(key) is not None}
    return {
        "action": action,
        "actor": actor[:128],
        "at": at.isoformat(timespec="seconds"),
        "before": selected(before),
        "after": selected(after),
    }


def _clean_name(value: object) -> tuple[str, str]:
    name = re.sub(r"\s+", " ", value).strip() if isinstance(value, str) else ""
    if not name or len(name) > _NAME_LIMIT:
        return "", f"Objective name is required and must be at most {_NAME_LIMIT} characters."
    return name, ""


def _clean_description(value: object) -> tuple[str, str]:
    if not isinstance(value, str) or len(value) > _DESCRIPTION_LIMIT:
        return "", f"Description must be text with at most {_DESCRIPTION_LIMIT} characters."
    return value.strip(), ""


def _clean_metric_target(metric: object, target: object) -> tuple[object, str]:
    if metric not in CATALOGUE:
        return None, "Choose a supported objective metric."
    from backend.portfolio.objectives import _number
    return _number(metric, target)


def _clean_scope(merged: dict, allowed_application_ids: set[str]) -> tuple[str, str, str]:
    scope = merged.get("scope", "portfolio")
    if scope not in {"portfolio", "system"}:
        return "", "", "Objective scope must be portfolio or system."
    application_id = str(merged.get("application_id") or "").strip()
    if scope == "system" and (not application_id or application_id not in allowed_application_ids):
        return "", "", "Choose a system that is visible in your portfolio."
    if scope == "portfolio":
        return scope, "", ""
    system_key = str(merged.get("system_key") or application_id).strip()
    if not system_key:
        return "", "", "Choose a stable system identity for this objective."
    return scope, application_id, system_key


def _clean_owner_due(merged: dict) -> tuple[str, str, str]:
    owner = merged.get("owner", "")
    if not isinstance(owner, str) or len(owner.strip()) > _OWNER_LIMIT:
        return "", "", f"Owner must be text with at most {_OWNER_LIMIT} characters."
    owner = re.sub(r"\s+", " ", owner).strip()
    due_date = merged.get("due_date", "")
    if due_date is None:
        due_date = ""
    if not isinstance(due_date, str):
        return "", "", "Due date must be an ISO-8601 date."
    due_date = due_date.strip()
    if due_date:
        try:
            date.fromisoformat(due_date)
        except ValueError:
            return "", "", "Due date must be an ISO-8601 date (YYYY-MM-DD)."
    return owner, due_date, ""


def clean_record(payload: object, allowed_application_ids: set[str], existing: dict[str, Any] | None = None) -> tuple[dict[str, Any], str]:
    """Validate a create/update payload without accepting caller-supplied audit fields."""
    if not isinstance(payload, dict):
        return {}, "Send the objective as a JSON object."
    current = existing or {}
    merged = {**current, **payload}
    name, problem = _clean_name(merged.get("name"))
    if problem:
        return {}, problem
    description, problem = _clean_description(merged.get("description", ""))
    if problem:
        return {}, problem
    target, problem = _clean_metric_target(merged.get("metric"), merged.get("target"))
    if problem or target is None:
        return {}, problem or "Objective target is required."
    scope, application_id, system_key = _clean_scope(merged, allowed_application_ids)
    if not scope:
        return {}, application_id
    owner, due_date, problem = _clean_owner_due(merged)
    if problem:
        return {}, problem
    return {
        "id": str(current.get("id") or uuid4().hex),
        "name": name,
        "description": description,
        "metric": merged["metric"],
        "target": target,
        "scope": scope,
        "application_id": application_id,
        "system_key": system_key,
        "owner": owner,
        "due_date": due_date,
        "status": str(current.get("status") or "active"),
        "created_at": current.get("created_at", ""),
        "updated_at": current.get("updated_at", ""),
        "created_by": current.get("created_by", ""),
        "updated_by": current.get("updated_by", ""),
        "history": list(current.get("history") or []),
    }, ""

def create(payload: object, allowed_application_ids: set[str], actor: str, now: datetime | None = None):
    at = _utc_now(now)
    record, problem = clean_record(payload, allowed_application_ids)
    if problem:
        return {}, problem
    record.update(created_at=at.isoformat(timespec="seconds"), updated_at=at.isoformat(timespec="seconds"),
                  created_by=actor, updated_by=actor)
    record["history"] = [_event("created", actor, at, None, record)]
    return record, ""


def update(existing: dict[str, Any], payload: object, allowed_application_ids: set[str], actor: str, now: datetime | None = None):
    at = _utc_now(now)
    record, problem = clean_record(payload, allowed_application_ids, existing)
    if problem:
        return {}, problem
    record["updated_at"] = at.isoformat(timespec="seconds")
    record["updated_by"] = actor
    record["history"] = (list(existing.get("history") or []) + [_event("updated", actor, at, existing, record)])[-MAX_HISTORY:]
    return record, ""


def retire(existing: dict[str, Any], actor: str, now: datetime | None = None) -> dict[str, Any]:
    at = _utc_now(now)
    record = {**existing, "status": "retired", "updated_at": at.isoformat(timespec="seconds"), "updated_by": actor}
    record["history"] = (list(existing.get("history") or []) + [_event("retired", actor, at, existing, record)])[-MAX_HISTORY:]
    return record


def _scan_time(application: dict[str, Any]) -> datetime | None:
    scan = application.get("scan") if isinstance(application.get("scan"), dict) else {}
    return (
        _timestamp(application.get("updated_at"))
        or _timestamp(scan.get("completed_at"))
        or _timestamp(scan.get("timestamp"))
        or _timestamp(application.get("generated_at"))
    )


def _actual_from_application(metric: str, application: dict[str, Any]) -> float | None:
    counts = application.get("severity_counts")
    if not isinstance(counts, dict):
        counts = (application.get("summary") or {}).get("severity_counts")
    if metric in {"max_critical", "max_high"}:
        value = counts.get(metric.removeprefix("max_")) if isinstance(counts, dict) else None
    elif metric == "min_maintainability":
        value = application.get("maintainability")
        value = value.get("rating") if isinstance(value, dict) else value
    else:
        value = ((application.get("health") or {}).get("overall") or {}).get("score")
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _scan_state(application: dict[str, Any], at: datetime) -> tuple[datetime | None, str, str, str]:
    scan_time = _scan_time(application)
    scan = application.get("scan") if isinstance(application.get("scan"), dict) else {}
    status = str(scan.get("status") or application.get("status") or "").lower()
    if status not in _COMPLETE_STATUSES:
        return scan_time, "unmeasured", "unavailable", "The latest scan is incomplete; a complete scan is required."
    if scan_time is None or scan_time > at + timedelta(minutes=5) or at - scan_time > timedelta(days=MAX_AGE_DAYS):
        reason = f"Latest complete scan is missing a valid timestamp or is older than {MAX_AGE_DAYS} days."
        return scan_time, "stale", "stale", reason
    return scan_time, "fresh", "fresh", ""


def _objective_met(metric: str, actual: float, target: float) -> bool:
    if metric in {"max_critical", "max_high"}:
        return actual <= target
    return actual >= target


def _objective_overdue(due_date: str, at: datetime, met: bool) -> bool:
    due = date.fromisoformat(due_date) if due_date else None
    return bool(due and due < at.date() and not met)


def evaluate_record(record: dict[str, Any], application: dict[str, Any] | None, now: datetime | None = None) -> dict[str, Any]:
    at = _utc_now(now)
    base = {
        "objective_id": record["id"], "status": record.get("status", "active"),
        "target": record["target"], "actual": None, "met": None, "scan_id": None,
        "scan_updated_at": None, "overdue": False, "freshness": "unavailable",
        "measurement_window_days": MAX_AGE_DAYS,
    }
    if record.get("status") == "retired":
        return {**base, "status": "retired"}
    if not application:
        return {**base, "status": "unmeasured", "reason": "No scan is available for this objective's scope."}
    base.update(scan_id=application.get("id"), scan_updated_at=application.get("updated_at"))
    scan_time, status, freshness, reason = _scan_state(application, at)
    if reason:
        return {**base, "status": status, "freshness": freshness, "reason": reason}
    actual = _actual_from_application(record["metric"], application)
    if actual is None:
        return {**base, "status": "unmeasured", "freshness": "fresh", "reason": "The selected metric is not present in this scan."}
    met = _objective_met(record["metric"], actual, record["target"])
    overdue = _objective_overdue(record.get("due_date", ""), at, met)
    return {
        **base, "status": "overdue" if overdue else "met" if met else "missed",
        "actual": actual, "met": met, "freshness": "fresh", "overdue": overdue, "reason": "",
    }

def _gate_failure(code: str, reason: str) -> dict[str, Any]:
    return {"passed": False, "code": code, "reason": reason, "results": []}


def _gate_timestamp_problem(payload: dict, at: datetime) -> dict | None:
    generated = _timestamp(payload.get("generated_at"))
    if generated is None or abs((at - generated).total_seconds()) > 300:
        return _gate_failure("stale_scan", "Objective gate rejected a missing or stale scan timestamp.")
    return None


def _gate_report_problem(label: str, report: dict, generated: datetime) -> dict | None:
    status = str((report.get("scan") or {}).get("status") or "").lower()
    if status not in _COMPLETE_STATUSES:
        return _gate_failure("incomplete_scan", f"The {label} scan is not complete; objective gates fail closed.")
    report_day = _timestamp(report.get("generated_at"))
    if report_day is None or report_day.date() != generated.date():
        return _gate_failure("stale_scan", f"The {label} report was not generated on the current gate-evaluation day.")
    return None


def _gate_input_problem(payload: dict, at: datetime) -> dict | None:
    problem = _gate_timestamp_problem(payload, at)
    if problem:
        return problem
    head, base = payload.get("head"), payload.get("base")
    if not isinstance(head, dict) or not isinstance(base, dict):
        return _gate_failure("invalid_reports", "Head and base reports must be JSON objects.")
    repository = str(payload.get("repository") or "").strip().lower()
    names = [str((report.get("repository") or {}).get("name") or "").lower() for report in (head, base)]
    if not _REPOSITORY.fullmatch(repository) or any(name != repository for name in names):
        return _gate_failure("repository_mismatch", "Head, base and registered repository identities must match.")
    generated = _timestamp(payload.get("generated_at"))
    for label, report in (("head", head), ("base", base)):
        problem = _gate_report_problem(label, report, generated)
        if problem:
            return problem
    return None


def _applicable_objectives(records: list[dict], application_key: str) -> list[dict]:
    return [
        item for item in records
        if item.get("status") == "active"
        and (item.get("scope") == "portfolio" or (
            item.get("scope") == "system" and (
                item.get("system_key") == application_key
                or (not item.get("system_key") and item.get("application_id") == application_key)
            )
        ))
    ]


def _evaluate_gate_objective(item: dict, head: dict, base: dict) -> dict:
    base_actual = _actual_from_application(item["metric"], base)
    head_actual = _actual_from_application(item["metric"], head)
    if base_actual is None or head_actual is None:
        problems, passed = ["Required objective metric is missing from the head or base scan; the gate fails closed."], False
    else:
        decision = gate(head, base, {item["metric"]: item["target"]}, severity="none")
        problems, passed = decision["problems"], decision["passed"]
    return {
        "objective_id": item["id"], "name": item["name"], "scope": item["scope"],
        "metric": item["metric"], "target": item["target"], "passed": passed,
        "problems": problems, "base_actual": base_actual, "head_actual": head_actual,
    }


def gate_evaluation(records: list[dict[str, Any]], payload: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    """Evaluate applicable objectives; stale or incomplete inputs fail closed."""
    at = _utc_now(now)
    problem = _gate_input_problem(payload, at)
    if problem:
        return problem
    head, base = payload["head"], payload["base"]
    repository = str(payload.get("repository") or "").strip().lower()
    application_key = str(payload.get("application_key") or payload.get("application_id") or "")
    applicable = _applicable_objectives(records, application_key)
    if not applicable:
        return {"passed": True, "code": "no_applicable_objectives", "reason": "No active objectives apply to this repository.", "results": []}
    results = [_evaluate_gate_objective(item, head, base) for item in applicable]
    failed = [item for item in results if not item["passed"]]
    return {
        "passed": not failed,
        "code": "objective_gate_failed" if failed else "passed",
        "reason": "; ".join(problem for item in failed for problem in item["problems"]) if failed else "All applicable portfolio and system objectives passed.",
        "results": results,
    }


def retire(existing: dict[str, Any], actor: str, now: datetime | None = None) -> dict[str, Any]:
    at = _utc_now(now)
    record = {**existing, "status": "retired", "updated_at": at.isoformat(timespec="seconds"), "updated_by": actor}
    record["history"] = (list(existing.get("history") or []) + [_event("retired", actor, at, existing, record)])[-MAX_HISTORY:]
    return record


def _scan_time(application: dict[str, Any]) -> datetime | None:
    scan = application.get("scan") if isinstance(application.get("scan"), dict) else {}
    return (
        _timestamp(application.get("updated_at"))
        or _timestamp(scan.get("completed_at"))
        or _timestamp(scan.get("timestamp"))
        or _timestamp(application.get("generated_at"))
    )


def _actual_from_application(metric: str, application: dict[str, Any]) -> float | None:
    counts = application.get("severity_counts")
    if not isinstance(counts, dict):
        counts = (application.get("summary") or {}).get("severity_counts")
    if metric in {"max_critical", "max_high"}:
        value = counts.get(metric.removeprefix("max_")) if isinstance(counts, dict) else None
    elif metric == "min_maintainability":
        value = application.get("maintainability")
        value = value.get("rating") if isinstance(value, dict) else value
    else:
        value = ((application.get("health") or {}).get("overall") or {}).get("score")
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _scan_state(application: dict[str, Any], at: datetime) -> tuple[datetime | None, str, str, str]:
    scan_time = _scan_time(application)
    scan = application.get("scan") if isinstance(application.get("scan"), dict) else {}
    status = str(scan.get("status") or application.get("status") or "").lower()
    if status not in _COMPLETE_STATUSES:
        return scan_time, "unmeasured", "unavailable", "The latest scan is incomplete; a complete scan is required."
    if scan_time is None or scan_time > at + timedelta(minutes=5) or at - scan_time > timedelta(days=MAX_AGE_DAYS):
        reason = f"Latest complete scan is missing a valid timestamp or is older than {MAX_AGE_DAYS} days."
        return scan_time, "stale", "stale", reason
    return scan_time, "fresh", "fresh", ""


def _objective_met(metric: str, actual: float, target: float) -> bool:
    if metric in {"max_critical", "max_high"}:
        return actual <= target
    return actual >= target


def _objective_overdue(due_date: str, at: datetime, met: bool) -> bool:
    due = date.fromisoformat(due_date) if due_date else None
    return bool(due and due < at.date() and not met)


def evaluate_record(record: dict[str, Any], application: dict[str, Any] | None, now: datetime | None = None) -> dict[str, Any]:
    at = _utc_now(now)
    base = {
        "objective_id": record["id"], "status": record.get("status", "active"),
        "target": record["target"], "actual": None, "met": None, "scan_id": None,
        "scan_updated_at": None, "overdue": False, "freshness": "unavailable",
        "measurement_window_days": MAX_AGE_DAYS,
    }
    if record.get("status") == "retired":
        return {**base, "status": "retired"}
    if not application:
        return {**base, "status": "unmeasured", "reason": "No scan is available for this objective's scope."}
    base.update(scan_id=application.get("id"), scan_updated_at=application.get("updated_at"))
    scan_time, status, freshness, reason = _scan_state(application, at)
    if reason:
        return {**base, "status": status, "freshness": freshness, "reason": reason}
    actual = _actual_from_application(record["metric"], application)
    if actual is None:
        return {**base, "status": "unmeasured", "freshness": "fresh", "reason": "The selected metric is not present in this scan."}
    met = _objective_met(record["metric"], actual, record["target"])
    overdue = _objective_overdue(record.get("due_date", ""), at, met)
    return {
        **base, "status": "overdue" if overdue else "met" if met else "missed",
        "actual": actual, "met": met, "freshness": "fresh", "overdue": overdue, "reason": "",
    }


