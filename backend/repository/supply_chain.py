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

from backend.repository.findings import FIRM, TENTATIVE, make_finding
from backend.repository.registry import PackageInfo, RepositoryActivity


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


def _read_document(root: Path) -> dict[str, Any]:
    path = Path(root) / ".secguard" / "supply-chain.json"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(document, dict) or document.get("version") != 1:
        return {}
    return document


def _valid_expiry(value: str) -> bool:
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _valid_rules(value: Any) -> bool:
    if not isinstance(value, list) or not value:
        return False
    return all(
        isinstance(rule, str) and rule.startswith(("REPO-SUP-", "REPO-DEP-"))
        for rule in value
    )


def _suppression_fields(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    return {
        "ecosystem": str(item.get("ecosystem") or "").strip().lower(),
        "package": str(item.get("package") or "").strip(),
        "reason": str(item.get("reason") or "").strip(),
        "expires": str(item.get("expires") or "").strip(),
        "rules": item.get("rules"),
    }


def _valid_suppression_fields(fields: dict[str, Any]) -> bool:
    has_identity = bool(fields["ecosystem"] and fields["package"] and len(fields["reason"]) >= 10)
    return has_identity and _valid_expiry(fields["expires"]) and _valid_rules(fields["rules"])


def _suppression_fields(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "ecosystem": str(item.get("ecosystem") or "").strip().lower(),
        "package": str(item.get("package") or "").strip(),
        "reason": str(item.get("reason") or "").strip(),
        "expires": str(item.get("expires") or "").strip(),
        "rules": item.get("rules"),
    }


def _valid_suppression_fields(fields: dict[str, Any]) -> bool:
    return all((
        bool(fields["ecosystem"]),
        bool(fields["package"]),
        len(fields["reason"]) >= 10,
        _valid_expiry(fields["expires"]),
        _valid_rules(fields["rules"]),
    ))


def _valid_suppression(item: Any) -> dict[str, str] | None:
    if not isinstance(item, dict):
        return None
    fields = _suppression_fields(item)
    if not _valid_suppression_fields(fields):
        return None
    return {
        "ecosystem": fields["ecosystem"],
        "package": fields["package"],
        "reason": fields["reason"],
        "expires": fields["expires"],
        "rules": ",".join(fields["rules"]),
    }


def _load_suppressions(entries: Any) -> tuple[dict[str, str], ...]:
    if not isinstance(entries, list):
        return ()
    valid = (_valid_suppression(item) for item in entries)
    return tuple(item for item in valid if item is not None)


def load_policy(root: Path) -> SupplyChainPolicy:
    """Load bounded thresholds and rationale/expiry-backed suppressions."""
    document = _read_document(root)
    thresholds = document.get("thresholds")
    if not isinstance(thresholds, dict):
        thresholds = {}
    return SupplyChainPolicy(
        new_package_days=int(_bounded_number(thresholds.get("new_package_days"), 90, 1, 3650)),
        low_adoption_weekly_downloads=int(_bounded_number(
            thresholds.get("low_adoption_weekly_downloads"), 1000, 0, 1000000000
        )),
        unmaintained_years=float(_bounded_number(
            thresholds.get("unmaintained_years"), 2.0, 0.25, 20
        )),
        minimum_commits_per_year=int(_bounded_number(
            thresholds.get("minimum_commits_per_year"), 5, 0, 10000
        )),
        suppressions=_load_suppressions(document.get("suppressions", [])),
    )


def suppression_for(policy: SupplyChainPolicy, ecosystem: str, package: str, rule_id: str, today: date):
    """Return an active suppression; expired entries never suppress findings."""
    for item in policy.suppressions:
        if item["ecosystem"] != ecosystem.lower():
            continue
        if item["package"].casefold() != package.casefold():
            continue
        if rule_id not in item["rules"].split(","):
            continue
        if date.fromisoformat(item["expires"]) >= today:
            return item
    return None

REGISTRY_SOURCES = {
    "pypi": "https://pypi.org",
    "npm": "https://registry.npmjs.org",
    "go": "https://proxy.golang.org",
    "rubygems": "https://rubygems.org",
    "nuget": "https://api.nuget.org",
    "cargo": "https://crates.io",
    "pub": "https://pub.dev",
    "maven": "https://repo1.maven.org/maven2",
    "packagist": "https://repo.packagist.org",
    "swifturl": "https://swiftpackageindex.com",
    "cocoapods": "https://trunk.cocoapods.org",
}

ABANDONED_YEARS = 4.0


def registry_source(ecosystem: str) -> str | None:
    return REGISTRY_SOURCES.get(ecosystem.lower())


def typosquat_finding(dependency, squat, evidence, policy: SupplyChainPolicy):
    name = dependency.name
    location = f"{dependency.manifest}:{dependency.line}" if dependency.line else dependency.manifest
    age_days = evidence.get("age_days")
    downloads = evidence.get("weekly_downloads")
    suspicious_registry = (
        age_days is not None and age_days < policy.new_package_days
    ) or (
        downloads is not None and downloads < policy.low_adoption_weekly_downloads
    )
    published = f" It was first published {age_days} days ago." if age_days is not None else ""
    adopted = f" It has {downloads} downloads in the last week." if downloads is not None else ""
    return make_finding(
        "REPO-SUP-001",
        "critical" if suspicious_registry else "high",
        f"`{name}` differs from the popular package `{squat.target}` by {squat.technique}." + published + adopted,
        f"Confirm `{name}` is the package you intended. If you meant `{squat.target}`, replace it, "
        "rotate any credentials available to builds that installed it, and review the install scripts it ran.",
        location,
        {**evidence, "lookalike_of": squat.target, "technique": squat.technique, "age_days": age_days, "weekly_downloads": downloads},
        confidence=FIRM if suspicious_registry else TENTATIVE,
    )


def unmaintained_finding(dependency, info: PackageInfo, activity: RepositoryActivity | None, idle_years: float, evidence):
    name = dependency.name
    location = f"{dependency.manifest}:{dependency.line}" if dependency.line else dependency.manifest
    commits = activity.commits_last_year if activity else None
    contributors = activity.contributors if activity else None
    detail = f" and {commits} commits in the last year" if commits is not None else ""
    detail += f"; {contributors} contributors" if contributors is not None else ""
    return make_finding(
        "REPO-DEP-003",
        "medium" if idle_years >= ABANDONED_YEARS else "low",
        f"{name} has had no release for {idle_years:.1f} years{detail}.",
        f"Check whether {name} is still maintained; budget for a fork or replacement if not.",
        location,
        {**evidence, "latest_release": info.latest_release, "idle_years": round(idle_years, 1),
         "commits_last_year": commits, "contributors": contributors},
    )
