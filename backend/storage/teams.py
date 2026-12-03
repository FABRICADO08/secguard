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


def remove_application_keys(keys: set[str]) -> int:
    """Remove a deleted application/repository from every team and business unit."""
    current = load()
    changed = 0
    for team in current:
        before = list(team.get("applications") or [])
        after = [key for key in before if str(key).lower() not in keys]
        if after != before:
            team["applications"] = after
            changed += len(before) - len(after)
    if changed:
        save(current)
    return changed
