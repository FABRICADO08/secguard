"""Ownership and deadlines for the portfolio overview: who owns a system and what is overdue."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, datetime, timezone
from statistics import fmean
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


def _team_members(team: dict[str, Any], systems: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if team["id"] == "unassigned":
        return [system for system in systems if not system["team_ids"]]
    return [system for system in systems if team["id"] in system["team_ids"]]


def _severity_totals(members: list[dict[str, Any]]) -> dict[str, int]:
    totals = empty_severity_counts()
    for system in members:
        for severity in SEVERITIES:
            totals[severity] += system["severity_counts"].get(severity, 0)
    return totals


def _average(values) -> float | None:
    measured = [float(value) for value in values if isinstance(value, (int, float)) and not isinstance(value, bool)]
    return round(fmean(measured), 1) if measured else None


def _health_score(system: dict[str, Any]) -> Any:
    return ((system.get("health") or {}).get("overall") or {}).get("score")


def _maintainability_score(system: dict[str, Any]) -> Any:
    value = system.get("maintainability")
    return value.get("rating") if isinstance(value, dict) else value


def _objective_totals(members: list[dict[str, Any]]) -> dict[str, int]:
    results = [
        result for system in members
        for result in (system.get("objectives") or {}).get("results", [])
    ]
    return {
        "total": len(results),
        "met": sum(result.get("met") is True for result in results),
        "missed": sum(result.get("met") is False for result in results),
        "unmeasured": sum(result.get("met") is None for result in results),
    }


def _findings_total(members: list[dict[str, Any]]) -> int:
    return sum(int(system.get("total_findings") or 0) for system in members)


def _rollup(team: dict[str, Any], systems: list[dict[str, Any]]) -> dict[str, Any]:
    members = _team_members(team, systems)
    measured = [system for system in members if system.get("metrics_available") is True]
    return {
        "id": team["id"], "name": team.get("name", ""),
        "business_unit": team.get("business_unit", ""), "owner": team.get("owner", ""),
        "systems": len(members), "measured_systems": len(measured),
        "findings": _findings_total(members), "severity_counts": _severity_totals(members),
        "risk_score": _average(system.get("risk_score") for system in measured),
        "health_score": _average(_health_score(system) for system in measured),
        "maintainability_score": _average(_maintainability_score(system) for system in measured),
        "objectives": _objective_totals(members),
        "overdue": sum(system["overdue"] for system in members),
    }

def _enrich_system(system: dict[str, Any], sources: Sources, teams: list[dict[str, Any]], today: date) -> None:
    application = sources.application(str(system["id"]))
    members = _teams_of(sources.repository(application).lower(), teams)
    system["team_ids"] = [team["id"] for team in members]
    system["teams"] = [team.get("name", "") for team in members]
    scan = {
        **application, "severity_counts": system["severity_counts"],
        "health": system.get("health") or {}, "maintainability": system.get("maintainability"),
    }
    system["objectives"] = evaluate(sources.objectives, scan)
    system["overdue"] = _overdue_count(
        application, sources.findings(str(system["id"])), sources.records, today
    )


def _enrich_systems(systems: list[dict[str, Any]], sources: Sources, teams: list[dict[str, Any]], today: date) -> None:
    for system in systems:
        _enrich_system(system, sources, teams, today)


def _team_rollups(teams: list[dict[str, Any]], systems: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rollups = [_rollup(team, systems) for team in teams]
    unassigned = [system for system in systems if not system["team_ids"]]
    if unassigned:
        rollups.append(_rollup(
            {"id": "unassigned", "name": "Unassigned", "business_unit": "", "owner": ""},
            unassigned,
        ))
    return rollups


def add_oversight(
    summary: dict[str, Any],
    sources: Sources,
    teams: list[dict[str, Any]],
    today: date | None = None,
) -> dict[str, Any]:
    """Add overdue counts and team membership to every system, plus a team rollup."""
    current_day = today or datetime.now(timezone.utc).date()
    systems = summary["systems"]
    _enrich_systems(systems, sources, teams, current_day)
    summary["totals"]["overdue"] = sum(system["overdue"] for system in systems)
    summary["teams"] = _team_rollups(teams, systems)
    return summary
