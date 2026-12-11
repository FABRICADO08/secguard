"""
Portfolio open-source health: every third-party library across the
latest scan of each accessible supported system.

The answer to "which applications ship this library, and at which
version?" needs one inventory over all systems, so dependencies are
folded by ecosystem and package name. Each library keeps the systems
using it, the advisories found against those versions, how far the
oldest usage is behind the latest release and the most restrictive
licence any usage declares.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass
from hashlib import sha256
from typing import Any

from backend.portfolio.summary import lineage_key
from backend.repository.dependency import normalize_package
from backend.repository.licenses import (
    NETWORK_COPYLEFT,
    NON_COMMERCIAL,
    RESTRICTIVENESS,
    STRONG_COPYLEFT,
    UNKNOWN,
)
from backend.risk.severity import (
    SEVERITY_ORDER,
    empty_severity_counts,
    normalize_severity,
)

LICENCE_RISK = frozenset({STRONG_COPYLEFT, NETWORK_COPYLEFT, NON_COMMERCIAL})

REPOSITORY_PLATFORM = "Repository"


@dataclass(frozen=True)
class ComponentUsage:
    """One normalized package occurrence, linked to its system and source scan."""

    system_id: str
    system_key: str
    scan_id: str
    system: str
    scan_date: str
    manifest: str
    line: int
    dependency_path: str
    detected_version: str
    declared_spec: str
    version: str
    direct: bool
    scope: str
    reachability: str
    behind: dict[str, int]
    update_status: str
    advisories: list[str]
    advisory_details: list[dict[str, Any]]
    advisory_status: str
    advisory_checked_at: str
    advisory_latest_record_modified_at: str
    license_spdx: str
    license_category: str
    license_policy: dict[str, Any]
    license_provenance: dict[str, Any]


@dataclass(frozen=True)
class PortfolioComponent:
    """A deduplicated package across systems, retaining all per-scan usages."""

    ecosystem: str
    name: str
    latest: str
    aliases: list[str]
    systems: int
    versions: list[str]
    declared_specs: list[str]
    license: str
    license_category: str
    license_risk: bool
    license_unknown_usages: int
    license_policy_status: str
    license_policy_violations: int
    license_policy_reviews: int
    license_policy_exceptions: int
    advisories: list[dict[str, Any]]
    severity: str
    major_behind: int
    update_status: str
    usages: list[dict[str, Any]]


def _moment(application: dict[str, Any]) -> str:
    return str(application.get("updated_at") or application.get("created_at") or "")


def latest_repository_systems(applications: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Latest repository or supported low-code scan for each accessible system."""
    supported = {REPOSITORY_PLATFORM, "Mendix", "OutSystems"}
    latest: dict[str, dict[str, Any]] = {}
    for application in applications:
        platform = str(application.get("platform") or "")
        has_repository_data = isinstance(application.get("repository"), dict)
        if platform not in supported and not has_repository_data:
            continue
        key = lineage_key(application)
        if key not in latest or _moment(application) >= _moment(latest[key]):
            latest[key] = application
    return sorted(latest.values(), key=lambda item: str(item.get("name") or "").lower())


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _behind(dependency: dict[str, Any]) -> dict[str, int]:
    freshness = dependency.get("freshness")
    behind = freshness.get("behind") if isinstance(freshness, dict) else None
    behind = behind if isinstance(behind, dict) else {}
    return {part: _count(behind.get(part)) for part in ("major", "minor", "patch")}


def _advisories(dependency: dict[str, Any]) -> list[dict[str, Any]]:
    raw = dependency.get("vulnerabilities")
    advisories = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict) or not _text(item.get("id")):
            continue
        advisories.append(
            {
                "id": item["id"],
                "severity": normalize_severity(item.get("severity")),
                "summary": _text(item.get("summary"))[:300],
                "minimum_fix": _text(item.get("minimum_fix")),
                "source": _text(item.get("source")),
                "source_url": _text(item.get("url")) or _text(item.get("source_url")),
                "source_modified_at": _text(item.get("source_modified_at")),
                "aliases": [
                    _text(alias) for alias in item.get("aliases", [])
                    if _text(alias)
                ] if isinstance(item.get("aliases"), list) else [],
            }
        )
    return advisories


def _policy_evidence(dependency: dict[str, Any]) -> dict[str, Any]:
    policy = dependency.get("license_policy")
    policy = policy if isinstance(policy, dict) else {}
    exception = policy.get("exception") if isinstance(policy.get("exception"), dict) else None
    return {
        "outcome": _text(policy.get("outcome")) or "unknown",
        "status": _text(policy.get("status")) or "unknown",
        "reason": _text(policy.get("reason")),
        "observed_at": _text(policy.get("observed_at")),
        "exception": exception,
    }


def _update_status(dependency: dict[str, Any]) -> str:
    freshness = dependency.get("freshness")
    if not _text(dependency.get("version")) or not isinstance(freshness, dict) or not _text(freshness.get("latest")):
        return "unknown"
    if not isinstance(freshness.get("behind"), dict):
        return "unknown"
    return "behind" if any(_behind(dependency).values()) else "current"


def _usage(system: dict[str, Any], dependency: dict[str, Any]) -> dict[str, Any]:
    detected = _text(dependency.get("version"))
    declared = _text(dependency.get("spec"))
    advisories = _advisories(dependency)
    model = ComponentUsage(
        system_id=system["id"],
        system_key=system["system_key"],
        scan_id=system["scan_id"],
        system=system["name"],
        scan_date=system["scan_date"],
        manifest=_text(dependency.get("manifest")),
        line=_count(dependency.get("line")),
        dependency_path=_text(dependency.get("dependency_path")) or "unknown",
        detected_version=detected,
        declared_spec=declared,
        version=detected or declared,
        direct=dependency.get("direct") is True,
        scope=_text(dependency.get("scope")),
        reachability=_text(dependency.get("reachability")) or "unknown",
        behind=_behind(dependency),
        update_status=_update_status(dependency),
        advisories=[advisory["id"] for advisory in advisories],
        advisory_details=advisories,
        advisory_status=system["advisory_status"],
        advisory_checked_at=system["advisory_checked_at"],
        advisory_latest_record_modified_at=system["advisory_latest_record_modified_at"],
        license_spdx=_text(dependency.get("license_spdx")) or _text(dependency.get("license")),
        license_category=_text(dependency.get("license_category")) or UNKNOWN,
        license_policy=_policy_evidence(dependency),
        license_provenance=(
            dependency.get("license_provenance")
            if isinstance(dependency.get("license_provenance"), dict)
            else {}
        ),
    )
    return asdict(model)


def _worst(severities: list[str]) -> str:
    return max(severities, key=lambda severity: SEVERITY_ORDER.get(severity, 0), default="")


def _most_restrictive(categories: list[str]) -> str:
    known = [category for category in categories if category in RESTRICTIVENESS]
    return max(known, key=RESTRICTIVENESS.__getitem__, default=UNKNOWN)


def _library_key(dependency: dict[str, Any]) -> tuple[str, str] | None:
    name = _text(dependency.get("name")).strip()
    if not name:
        return None
    ecosystem = _text(dependency.get("ecosystem"))
    return ecosystem, normalize_package(ecosystem, name).lower()


def _new_library(dependency: dict[str, Any]) -> dict[str, Any]:
    return {
        "ecosystem": _text(dependency.get("ecosystem")),
        "name": _text(dependency.get("name")).strip(),
        "latest": "",
        "_latest_at": "",
        "_names": set(),
        "_licences": {},
        "_advisories": {},
        "usages": [],
    }


def _add_usage(library: dict[str, Any], system: dict[str, Any], dependency: dict[str, Any]) -> None:
    library["usages"].append(_usage(system, dependency))
    freshness = dependency.get("freshness")
    latest = _text(freshness.get("latest")) if isinstance(freshness, dict) else ""
    if latest and system["scan_date"] >= library["_latest_at"]:
        library["latest"], library["_latest_at"] = latest, system["scan_date"]
    licence = _text(dependency.get("license_spdx")) or _text(dependency.get("license"))
    category = _text(dependency.get("license_category")) or UNKNOWN
    library["_licences"].setdefault(category, licence)
    library["_names"].add(_text(dependency.get("name")).strip())
    for advisory in _advisories(dependency):
        _add_advisory(library["_advisories"], advisory)


def _add_advisory(advisories: dict[str, dict[str, Any]], advisory: dict[str, Any]) -> None:
    """One entry per advisory ID; each installed version may have its own fix."""
    entry = advisories.setdefault(advisory["id"], {**advisory, "_fixes": set()})
    if advisory["minimum_fix"]:
        entry["_fixes"].add(advisory["minimum_fix"])


def _with_fixes(advisory: dict[str, Any]) -> dict[str, Any]:
    fixes = advisory.pop("_fixes")
    return {**advisory, "minimum_fix": ", ".join(sorted(fixes))}


def _library_policy_status(usages: list[dict[str, Any]]) -> str:
    statuses = {usage["license_policy"]["status"] for usage in usages}
    for status in ("violation", "review_required", "compliant_with_exception", "compliant"):
        if status in statuses:
            return status
    return "unknown"


def _library_update_status(usages: list[dict[str, Any]]) -> str:
    statuses = {usage["update_status"] for usage in usages}
    if "behind" in statuses:
        return "behind"
    if "unknown" in statuses:
        return "unknown"
    return "current"


def _sorted_library_advisories(library: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(
        map(_with_fixes, library.pop("_advisories").values()),
        key=lambda item: (-SEVERITY_ORDER.get(item["severity"], 0), item["id"]),
    )


def _sorted_library_usages(library: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(
        library["usages"],
        key=lambda usage: (usage["system"].lower(), usage["version"]),
    )


def _detected_versions(usages: list[dict[str, Any]]) -> list[str]:
    return sorted({usage["detected_version"] for usage in usages if usage["detected_version"]})


def _declared_specs(usages: list[dict[str, Any]]) -> list[str]:
    return sorted({usage["declared_spec"] for usage in usages if usage["declared_spec"]})


def _unknown_licence_usages(usages: list[dict[str, Any]]) -> int:
    return sum(usage["license_category"] == UNKNOWN for usage in usages)


def _portfolio_component(library, names, licences, advisories, usages, category):
    model = PortfolioComponent(
        ecosystem=library["ecosystem"],
        name=library["name"],
        latest=library["latest"],
        aliases=sorted(names - {library["name"]}),
        systems=len({usage["system_id"] for usage in usages}),
        versions=_detected_versions(usages),
        declared_specs=_declared_specs(usages),
        license=licences.get(category, ""),
        license_category=category,
        license_risk=category in LICENCE_RISK,
        license_unknown_usages=_unknown_licence_usages(usages),
        license_policy_status=_library_policy_status(usages),
        license_policy_violations=sum(usage["license_policy"]["status"] == "violation" for usage in usages),
        license_policy_reviews=sum(usage["license_policy"]["status"] == "review_required" for usage in usages),
        license_policy_exceptions=sum(usage["license_policy"]["status"] == "compliant_with_exception" for usage in usages),
        advisories=advisories,
        severity=_worst([item["severity"] for item in advisories]),
        major_behind=max((usage["behind"]["major"] for usage in usages), default=0),
        update_status=_library_update_status(usages),
        usages=usages,
    )
    return asdict(model)


def _finish_library(library: dict[str, Any]) -> dict[str, Any]:
    names = library.pop("_names")
    licences = library.pop("_licences")
    advisories = _sorted_library_advisories(library)
    usages = _sorted_library_usages(library)
    category = _most_restrictive(list(licences))
    return _portfolio_component(library, names, licences, advisories, usages, category)


def _mapping(value: Any, key: str) -> dict[str, Any]:
    item = value.get(key) if isinstance(value, dict) else None
    return item if isinstance(item, dict) else {}


def _advisory_source(report: dict[str, Any]) -> dict[str, str]:
    osv = _mapping(_mapping(report, "advisory_sources"), "osv")
    statistics = _mapping(report, "statistics")
    return {
        "status": _text(osv.get("status")) or _text(statistics.get("advisory_lookup_status")) or "unknown",
        "checked_at": _text(osv.get("checked_at")),
        "latest_record_modified_at": _text(osv.get("latest_record_modified_at")),
    }


def _component_inventory_status(report: dict[str, Any]) -> tuple[str, str, int]:
    if not isinstance(report.get("dependencies"), list):
        return "not_provided", "This scan did not provide a package dependency inventory; zero components must not be interpreted as clean.", 0
    scan = _mapping(report, "scan")
    coverage = _mapping(scan, "coverage")
    unsupported = _count(coverage.get("unsupported_manifests"))
    if str(scan.get("status") or "completed").lower() == "partial" or unsupported:
        note = f"Partial package inventory; {unsupported} unsupported manifest(s) were not inventoried."
        return "partial", note, unsupported
    return "available", "", unsupported


def _system_key(summary: dict[str, Any]) -> str:
    return sha256(lineage_key(summary).encode("utf-8")).hexdigest()[:16]


def _system_record(application: dict[str, Any], summary: dict[str, Any]) -> dict[str, Any]:
    report = _mapping(application, "repository")
    freshness = _mapping(report, "freshness")
    aspect = _mapping(_mapping(report, "health"), "open_source")
    advisory = _advisory_source(report)
    status = advisory["status"]
    inventory_status, inventory_note, unsupported = _component_inventory_status(report)
    return {
        "id": str(summary.get("id") or ""),
        "system_key": _system_key(summary),
        "scan_id": str(summary.get("id") or ""),
        "name": str(summary.get("name") or summary.get("repository") or ""),
        "platform": str(summary.get("platform") or "Unknown"),
        "scan_date": _moment(summary),
        "component_inventory_status": inventory_status,
        "component_inventory_note": inventory_note,
        "component_inventory_unsupported_manifests": unsupported,
        "rating": aspect.get("stars"),
        "libyears": freshness.get("libyears"),
        "freshness_index": freshness.get("freshness_index"),
        "advisory_status": status,
        "advisory_checked_at": advisory["checked_at"],
        "advisory_latest_record_modified_at": advisory["latest_record_modified_at"],
        "advisory_coverage_complete": status in {"available", "not_applicable"},
    }

def _list(report: Any, key: str) -> list[dict[str, Any]]:
    raw = report.get(key) if isinstance(report, dict) else None
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def _advisory_key(advisory_id: str, item: dict[str, Any]) -> tuple[str, str, str]:
    return advisory_id, _text(item.get("package")).lower(), _text(item.get("version"))


def _advisory_index(report: Any) -> dict[Any, dict[str, Any]]:
    """Advisory records by ID and by (ID, package, version); the report has one per affected version."""
    index: dict[Any, dict[str, Any]] = {}
    for item in _list(report, "vulnerabilities"):
        advisory_id = _text(item.get("id"))
        index.setdefault(advisory_id, item)
        index[_advisory_key(advisory_id, item)] = item
    return index


def _resolved(dependency: dict[str, Any], index: dict[Any, dict[str, Any]]) -> dict[str, Any]:
    """Scanner dependencies name their advisories by ID; the details sit in the report."""
    raw = dependency.get("vulnerabilities")
    items = raw if isinstance(raw, list) else []
    target = {"package": dependency.get("name"), "version": dependency.get("version")}
    return {
        **dependency,
        "vulnerabilities": [
            index.get(_advisory_key(item, target)) or index.get(item, {"id": item}) if isinstance(item, str) else item
            for item in items
        ],
    }


def _dependencies(application: dict[str, Any]) -> list[dict[str, Any]]:
    report = application.get("repository")
    index = _advisory_index(report)
    return [_resolved(dependency, index) for dependency in _list(report, "dependencies")]


def _dependency_flags(dependency: dict[str, Any]) -> tuple[str, bool, bool, bool]:
    return (
        _worst([item["severity"] for item in _advisories(dependency)]),
        dependency.get("direct") is True,
        _behind(dependency)["major"] > 0,
        _text(dependency.get("license_category")) in LICENCE_RISK,
    )


def _system_totals(system: dict[str, Any], dependencies: list[dict[str, Any]]) -> dict[str, Any]:
    flags = [_dependency_flags(dependency) for dependency in dependencies]
    severities = [flag[0] for flag in flags if flag[0]]
    return {
        **system,
        "dependencies": len(dependencies),
        "direct": sum(flag[1] for flag in flags),
        "vulnerable": len(severities),
        "severity": _worst(severities),
        "major_behind": sum(flag[2] for flag in flags),
        "license_risk": sum(flag[3] for flag in flags),
        "license_policy_violations": sum(
            _policy_evidence(dependency)["status"] == "violation" for dependency in dependencies
        ),
        "license_policy_reviews": sum(
            _policy_evidence(dependency)["status"] == "review_required" for dependency in dependencies
        ),
        "license_policy_exceptions": sum(
            _policy_evidence(dependency)["status"] == "compliant_with_exception" for dependency in dependencies
        ),
    }


def _library_base_totals(libraries: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "libraries": len(libraries),
        "usages": sum(len(library["usages"]) for library in libraries),
        "vulnerable": sum(bool(library["advisories"]) for library in libraries),
        "major_behind": sum(bool(library["major_behind"]) for library in libraries),
        "license_risk": sum(bool(library["license_risk"]) for library in libraries),
    }


def _library_policy_totals(libraries: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "license_policy_violations": sum(library["license_policy_violations"] for library in libraries),
        "license_policy_reviews": sum(library["license_policy_reviews"] for library in libraries),
        "license_policy_exceptions": sum(library["license_policy_exceptions"] for library in libraries),
    }


def _library_usage_totals(libraries: list[dict[str, Any]]) -> dict[str, int]:
    return {**_library_base_totals(libraries), **_library_policy_totals(libraries)}


def _advisory_license_totals(
    libraries: list[dict[str, Any]],
) -> tuple[dict[str, int], dict[str, int]]:
    advisories = empty_severity_counts()
    licences: dict[str, int] = {}
    for library in libraries:
        for advisory in library["advisories"]:
            advisories[advisory["severity"]] += 1
        category = library["license_category"]
        licences[category] = licences.get(category, 0) + 1
    return advisories, dict(sorted(licences.items()))


def _incomplete_advisory_count(systems: list[dict[str, Any]]) -> int:
    return sum(
        1 for system in systems
        if system.get("advisory_status") not in {"available", "not_applicable"}
    )


def _totals(systems: list[dict[str, Any]], libraries: list[dict[str, Any]]) -> dict[str, Any]:
    advisories, licences = _advisory_license_totals(libraries)
    return {
        "systems": len(systems),
        **_library_usage_totals(libraries),
        "advisory_incomplete": _incomplete_advisory_count(systems),
        "inventory_unavailable": sum(
            system["component_inventory_status"] != "available" for system in systems
        ),
        "advisories": advisories,
        "license_categories": licences,
    }

def _library_order(library: dict[str, Any]) -> tuple:
    return (
        -SEVERITY_ORDER.get(library["severity"], -1) if library["severity"] else 1,
        -library["systems"],
        library["name"].lower(),
    )


def open_source_overview(
    applications: list[dict[str, Any]],
    load: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    """Fold the dependencies of every system's latest scan into one library inventory."""
    systems: list[dict[str, Any]] = []
    libraries: dict[tuple[str, str], dict[str, Any]] = {}
    for summary in latest_repository_systems(applications):
        application = load(str(summary.get("id") or ""))
        dependencies = _dependencies(application)
        system = _system_record(application, summary)
        systems.append(_system_totals(system, dependencies))
        for dependency in dependencies:
            key = _library_key(dependency)
            if key is not None:
                _add_usage(libraries.setdefault(key, _new_library(dependency)), system, dependency)
    finished = sorted((_finish_library(library) for library in libraries.values()), key=_library_order)
    return {"totals": _totals(systems, finished), "systems": systems, "libraries": finished}
