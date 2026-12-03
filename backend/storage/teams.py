"""Persistence of teams and business units."""

from __future__ import annotations

from typing import Any

from backend.storage import portfolio_settings

_KEY = "teams"


def load() -> list[dict[str, Any]]:
    teams = portfolio_settings.load(_KEY).get("teams")
    return [team for team in teams if isinstance(team, dict)] if isinstance(teams, list) else []


def save(teams: list[dict[str, Any]]) -> None:
    portfolio_settings.save(_KEY, {"teams": teams})

def remove_application(application_id: str) -> int:
    """Remove one application reference from all teams and business units."""
    current = load()
    updated = []
    removed = 0
    for team in current:
        applications = team.get("applications", [])
        filtered = [item for item in applications if str(item) != application_id]
        removed += len(applications) - len(filtered)
        updated.append({**team, "applications": filtered})
    if removed:
        save(updated)
    return removed
