"""Versioned repository-local policy for heuristic supply-chain signals.

The checked-in .secguard/supply-chain.json file is the policy audit trail:
changes are reviewable in Git history. Invalid values fall back to defaults.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SupplyChainPolicy:
    new_package_days: int = 90
    low_adoption_weekly_downloads: int = 1000
    unmaintained_years: float = 2.0
    minimum_commits_per_year: int = 5
    suppressions: tuple[dict[str, str], ...] = ()


def _bounded_number(value: Any, default: int | float, minimum: int | float, maximum: int | float):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return value if minimum <= value <= maximum else default


def load_policy(root: Path) -> SupplyChainPolicy:
    """Load validated thresholds and rationale/expiry-backed suppressions."""
    path = Path(root) / ".secguard" / "supply-chain.json"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return SupplyChainPolicy()
    if not isinstance(document, dict) or document.get("version") != 1:
        return SupplyChainPolicy()
    thresholds = document.get("thresholds")
    thresholds = thresholds if isinstance(thresholds, dict) else {}
    entries = document.get("suppressions", [])
    suppressions = []
    for item in entries if isinstance(entries, list) else []:
        if not isinstance(item, dict):
            continue
        ecosystem = str(item.get("ecosystem") or "").strip().lower()
        package = str(item.get("package") or "").strip()
        reason = str(item.get("reason") or "").strip()
        expires = str(item.get("expires") or "").strip()
        rules = item.get("rules")
        try:
            date.fromisoformat(expires)
        except ValueError:
            continue
        if not ecosystem or not package or len(reason) < 10:
            continue
        if not isinstance(rules, list) or not rules or any(
            not isinstance(rule, str) or not rule.startswith(("REPO-SUP-", "REPO-DEP-"))
            for rule in rules
        ):
            continue
        suppressions.append({
            "ecosystem": ecosystem, "package": package, "reason": reason,
            "expires": expires, "rules": ",".join(rules),
        })
    return SupplyChainPolicy(
        new_package_days=int(_bounded_number(thresholds.get("new_package_days"), 90, 1, 3650)),
        low_adoption_weekly_downloads=int(_bounded_number(thresholds.get("low_adoption_weekly_downloads"), 1000, 0, 1000000000)),
        unmaintained_years=float(_bounded_number(thresholds.get("unmaintained_years"), 2.0, 0.25, 20)),
        minimum_commits_per_year=int(_bounded_number(thresholds.get("minimum_commits_per_year"), 5, 0, 10000)),
        suppressions=tuple(suppressions),
    )


def suppression_for(policy: SupplyChainPolicy, ecosystem: str, package: str, rule_id: str, today: date):
    """Return an active suppression; expired entries never suppress findings."""
    for item in policy.suppressions:
        if item["ecosystem"] != ecosystem.lower() or item["package"].casefold() != package.casefold():
            continue
        if rule_id not in item["rules"].split(","):
            continue
        if date.fromisoformat(item["expires"]) >= today:
            return item
    return None
