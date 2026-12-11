"""Ownership and deadlines for the portfolio overview: who owns a system and what is overdue."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, datetime, timezone
from typing import Any, NamedTuple

from backend.portfolio import triage
from backend.portfolio.objectives import evaluate
from backend.risk.severity import empty_severity_counts

SEVERITIES = tuple(empty_severity_counts())


class Sources(NamedTuple):
    """Where the overview reads each system's application, findings and triage records from."""

    application: Callable[[str], dict[str, Any]]
    findings: Callable[[str], list[dict[str, Any]]]
    records: Callable[[str], dict[str, dict[str, Any]]]
    repository: Callable[[dict[str, Any]], str]
    objectives: dict[str, Any]


def _teams_of(repository: str, teams: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [team for team in teams if repository and repository in team.get("applications", [])]


def _overdue_count(
    application: dict[str, Any],
    findings: list[dict[str, Any]],
    records_for: Callable[[str], dict[str, dict[str, Any]]],
    today: date,
) -> int:
    records = records_for(triage.system_key(application))
    annotated = triage.annotate(findings, records, today)
    return sum(1 for finding in annotated if finding["workflow"]["overdue"])


def _rollup(team: dict[str, Any], systems: list[dict[str, Any]]) -> dict[str, Any]:
    members = (
        [system for system in systems if not system["team_ids"]]
        if team["id"] == "unassigned"
        else [system for system in systems if team["id"] in system["team_ids"]]
    )
    counts = empty_severity_counts()
    for system in members:
        for severity in SEVERITIES:
            counts[severity] += system["severity_counts"].get(severity, 0)
    return {
        "id": team["id"],
        "name": team.get("name", ""),
        "business_unit": team.get("business_unit", ""),
        "owner": team.get("owner", ""),
        "systems": len(members),
        "severity_counts": counts,
        "overdue": sum(system["overdue"] for system in members),
    }


def add_oversight(
    summary: dict[str, Any],
    sources: Sources,
    teams: list[dict[str, Any]],
    today: date | None = None,
) -> dict[str, Any]:
    """Add overdue counts and team membership to every system, plus a team rollup."""
    today = today or datetime.now(timezone.utc).date()
    for system in summary["systems"]:
        application = sources.application(str(system["id"]))
        members = _teams_of(sources.repository(application).lower(), teams)
        system["team_ids"] = [team["id"] for team in members]
        system["teams"] = [team.get("name", "") for team in members]
        scan = {**application, "severity_counts": system["severity_counts"]}
        system["objectives"] = evaluate(sources.objectives, scan)
        system["overdue"] = _overdue_count(
            application, sources.findings(str(system["id"])), sources.records, today
        )
    summary["totals"]["overdue"] = sum(system["overdue"] for system in summary["systems"])
    summary["teams"] = [_rollup(team, summary["systems"]) for team in teams]
    unassigned = [system for system in summary["systems"] if not system["team_ids"]]
    if unassigned:
        summary["teams"].append(_rollup(
            {"id": "unassigned", "name": "Unassigned", "business_unit": "", "owner": ""},
            unassigned,
        ))
    return summary
