"""The weekly portfolio digest: current state plus findings introduced in the last week."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from backend.config import settings
from backend.notifications.channels import Message
from backend.portfolio.applications import application_name
from backend.portfolio.objectives import evaluate, new_findings
from backend.security import github_auth
from backend.storage import objectives as objective_store, teams as team_store
from backend.storage.scans import list_applications, load_application

DAYS = 7


def _findings(application_id: str) -> list[dict[str, Any]]:
    return (load_application(application_id).get("security") or {}).get("findings") or []


def _scans_by_repository() -> dict[str, list[dict[str, Any]]]:
    scans: dict[str, list[dict[str, Any]]] = {}
    for summary in list_applications():
        if summary.get("platform") != "Repository":
            continue
        key = github_auth.repository_name(summary).lower()
        if key:
            scans.setdefault(key, []).append(summary)
    for history in scans.values():
        history.sort(key=lambda summary: str(summary.get("updated_at") or ""))
    return scans


def _teams_by_repository() -> dict[str, list[dict[str, str]]]:
    """Return ownership metadata only; never expand the digest with other systems."""
    result: dict[str, list[dict[str, str]]] = {}
    for team in team_store.load():
        details = {
            "name": str(team.get("name") or "Unnamed team"),
            "business_unit": str(team.get("business_unit") or ""),
            "owner": str(team.get("owner") or ""),
        }
        for repository in team.get("applications") or []:
            key = str(repository or "").strip().lower()
            if key:
                result.setdefault(key, []).append(details)
    return result


def _count(findings: list[dict[str, Any]] | None, severity: str) -> int | None:
    return None if findings is None else sum(finding.get("severity") == severity for finding in findings)


def _added_since(history: list[dict[str, Any]], cutoff: str) -> list[dict[str, Any]] | None:
    """High and critical findings of the latest scan absent from the newest scan before the cutoff."""
    earlier = [summary for summary in history if str(summary.get("updated_at") or "") <= cutoff]
    first_scan_this_week = str(history[0].get("updated_at") or "") > cutoff
    if not earlier and not first_scan_this_week:
        return None
    # An application first scanned this week is compared with an empty baseline.
    base = {"findings": _findings(earlier[-1]["id"]) if earlier else [], "mendix": {"analyzed": True}}
    return new_findings({"findings": _findings(history[-1]["id"])}, base, "high")


def digest_rows(now: datetime | None = None, days: int = DAYS) -> list[dict[str, Any]]:
    """Per application: latest scan, objective status, ownership and findings new in the period."""
    cutoff = ((now or datetime.now(timezone.utc)) - timedelta(days=days)).isoformat()
    objectives = objective_store.load()
    ownership = _teams_by_repository()
    rows = []
    for key, history in sorted(_scans_by_repository().items()):
        latest = history[-1]
        added = _added_since(history, cutoff)
        application_id = str(latest.get("id") or "")
        link = (
            f"{settings.PUBLIC_URL.rstrip('/')}/application-health.html?application={application_id}"
            if settings.PUBLIC_URL and application_id else ""
        )
        rows.append(
            {
                "name": application_name(key, latest),
                "latest": latest,
                "application_id": application_id,
                "link": link,
                "teams": ownership.get(key, []),
                "objectives": evaluate(objectives, latest),
                "new_critical": _count(added, "critical"),
                "new_high": _count(added, "high"),
            }
        )
    return rows


def _open(rows: list[dict[str, Any]], severity: str) -> int:
    return sum((row["latest"].get("severity_counts") or {}).get(severity, 0) for row in rows)


def _summary_line(rows: list[dict[str, Any]]) -> str:
    measured = [row for row in rows if row["objectives"]["met"] is not None]
    meeting = [row for row in measured if row["objectives"]["met"]]
    return f"{len(rows)} applications · {len(meeting)} of {len(measured)} meet the objectives"


def _application_line(row: dict[str, Any], period_label: str = "week") -> str:
    latest = row["latest"]
    counts = latest.get("severity_counts") or {}
    overall = (latest.get("health") or {}).get("overall") or {}
    health = f"health {overall['score']} ({overall.get('grade', '-')})" if overall.get("score") is not None else "no health score"
    stars = latest.get("maintainability")
    rating = f"{float(stars):.1f} stars" if stars is not None else "no rating"
    status = {True: "objectives met", False: "objectives missed", None: "objectives not measured"}[row["objectives"]["met"]]
    new = "" if row["new_critical"] is None else f", +{row['new_critical']} critical / +{row['new_high']} high this {period_label}"
    deep_link = f" · Open: {row['link']}" if row.get("link") else ""
    return f"- {row['name']}: {health}, {rating}, {counts.get('critical', 0)} critical, {counts.get('high', 0)} high, {status}{new}{deep_link}"


def _digest_groups(rows: list[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        memberships = row.get("teams") or []
        if not memberships:
            groups.setdefault("Unassigned", []).append(row)
            continue
        for team in memberships:
            parts = [str(team.get("name") or "Unnamed team")]
            if team.get("business_unit"):
                parts.append(str(team["business_unit"]))
            if team.get("owner"):
                parts.append(f"owner {team['owner']}")
            groups.setdefault(" · ".join(parts), []).append(row)
    return sorted(groups.items(), key=lambda item: item[0].casefold())


def digest_message(rows: list[dict[str, Any]], period_label: str = "week") -> Message:
    new_critical = sum(row["new_critical"] or 0 for row in rows)
    new_high = sum(row["new_high"] or 0 for row in rows)
    lines = [
        _summary_line(rows),
        f"Open: {_open(rows, 'critical')} critical, {_open(rows, 'high')} high · new this {period_label}: {new_critical} critical, {new_high} high",
        "",
    ]
    for group, applications in _digest_groups(rows):
        lines.append(f"{group} ({len(applications)} systems)")
        lines.extend(_application_line(row, period_label) for row in applications)
        lines.append("")
    if not rows:
        lines.append("No applications have been scanned yet.")
    link = f"{settings.PUBLIC_URL.rstrip('/')}/applications.html" if settings.PUBLIC_URL else ""
    return Message(title="SecGuard daily digest" if period_label == "day" else "SecGuard weekly digest", lines=lines, link=link)
