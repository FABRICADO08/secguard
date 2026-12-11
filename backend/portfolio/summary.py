from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from backend.risk.severity import (
    empty_severity_counts,
    normalize_severity,
)

# Stars are the portfolio-level shorthand for the 0-100 risk score: a
# clean system earns the full five, the worst reachable score keeps half
# a star so the rating never collapses to nothing.
BEST_RATING = 5.0
WORST_RATING = 0.5

TREND_MONTHS = 12

DEFAULT_PORTS = {"http": 80, "https": 443}


def rating_for(score: Any) -> float:
    """Translate a 0-100 risk score into a 0.5-5.0 star rating."""

    try:
        value = float(score)
    except (TypeError, ValueError):
        value = 0.0

    value = min(max(value, 0.0), 100.0)

    span = BEST_RATING - WORST_RATING

    return round(BEST_RATING - (value / 100.0) * span, 1)


def _normalize_target(value: str) -> str:
    """
    Normalise a URL for comparison.

    Scheme and host are case-insensitive, the rest of a URL is not, so
    only those are lowercased; a default port and a trailing slash carry
    no meaning either and are dropped.

    Only HTTP authorities work that way. A model upload is identified by
    a synthetic ``mendix-model://<filename>`` URL whose "host" is a file
    name, so it is compared verbatim.
    """

    try:
        parts = urlsplit(value)

        if not parts.netloc or parts.scheme.lower() not in DEFAULT_PORTS:
            return value.rstrip("/")

        host = parts.hostname or ""

        port = parts.port
    except ValueError:
        return value.rstrip("/")

    if port and port != DEFAULT_PORTS.get(parts.scheme.lower()):
        host = f"{host}:{port}"

    return urlunsplit(
        (
            parts.scheme.lower(),
            host,
            parts.path.rstrip("/"),
            parts.query,
            "",
        )
    )


def lineage_key(application: dict[str, Any]) -> str:
    """
    Identify the system a scan belongs to.

    Every scan writes its own application record, so repeated scans of
    one target are only recognisable by the target they addressed. The
    requested URL is what the analyst keeps re-scanning, so it decides
    the system even when a redirect sends the scan somewhere else.
    """

    for field in ("requested_url", "url", "final_url", "name"):
        value = str(application.get(field) or "").strip()

        if value:
            return _normalize_target(value)

    return str(application.get("id") or "")


def finding_key(finding: dict[str, Any]) -> str:
    """Identity of a finding across scans of the same system."""

    return "|".join(
        str(finding.get(field) or "")
        for field in ("rule_id", "location", "title")
    )


def _scan_moment(application: dict[str, Any]) -> str:
    return str(
        application.get("updated_at")
        or application.get("created_at")
        or ""
    )


def _month_of(moment: str) -> str:
    return moment[:7]


def _is_incomplete_scan(scan: dict[str, Any]) -> bool:
    return str(scan.get("status") or "").lower() in {
        "partial", "failed", "cancelled", "unsupported", "unknown"
    }


def _counts(findings: Iterable[dict[str, Any]]) -> dict[str, int]:
    counts = empty_severity_counts()

    for finding in findings:
        counts[normalize_severity(finding.get("severity"))] += 1

    return counts


def _deltas(
    current: dict[str, int],
    previous: dict[str, int] | None,
) -> dict[str, int]:
    if previous is None:
        return {key: 0 for key in current}

    return {
        key: value - previous.get(key, 0)
        for key, value in current.items()
    }


def _severity_rank(finding: dict[str, Any]) -> int:
    """Higher values represent greater severity; unknown levels rank lowest."""
    return {
        "informational": 0,
        "info": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }.get(normalize_severity(finding.get("severity")), 0)


def _activity(
    current: list[dict[str, Any]],
    previous: list[dict[str, Any]] | None,
) -> dict[str, int]:
    """Classify new, persistent, regressed and resolved findings."""
    current_by_key = {finding_key(item): item for item in current}
    if previous is None:
        return {
            "new": len(current_by_key),
            "existing": 0,
            "regressed": 0,
            "resolved": 0,
        }

    previous_by_key = {finding_key(item): item for item in previous}
    common = current_by_key.keys() & previous_by_key.keys()
    regressed = sum(
        _severity_rank(current_by_key[key]) > _severity_rank(previous_by_key[key])
        for key in common
    )
    return {
        "new": len(current_by_key.keys() - previous_by_key.keys()),
        "existing": len(common) - regressed,
        "regressed": regressed,
        "resolved": len(previous_by_key.keys() - current_by_key.keys()),
    }


def _recent_months(
    today: datetime,
    months: int,
) -> list[str]:
    year = today.year
    month = today.month

    labels = []

    for _ in range(months):
        labels.append(f"{year:04d}-{month:02d}")

        month -= 1

        if month == 0:
            month = 12
            year -= 1

    return list(reversed(labels))


def portfolio_summary(
    applications: list[dict[str, Any]],
    findings_for: Callable[[str], list[dict[str, Any]]],
    today: datetime | None = None,
    months: int = TREND_MONTHS,
) -> dict[str, Any]:
    """
    Fold every stored scan into one portfolio view.

    Scans of the same target form a lineage: the newest is the system's
    current state, and comparing it with its predecessor is what makes
    "new", "existing" and "resolved" answerable.
    """

    today = today or datetime.now(timezone.utc)
    lineages = _group_lineages(applications)
    trend = _empty_trend(_recent_months(today, months))
    systems = [
        _process_lineage(scans, findings_for, trend)
        for scans in lineages.values()
    ]
    systems.sort(
        key=lambda system: (
            -int(system.get("risk_score") or 0),
            str(system.get("name") or ""),
        )
    )
    totals = _portfolio_severity_counts(systems)
    component_totals = _portfolio_component_exposure(systems)
    ratings = [
        system["rating"] for system in systems
        if system.get("rating") is not None
    ]

    return {
        "generated_at": today.isoformat(),
        "systems": systems,
        "totals": {
            "systems": len(systems),
            "findings": sum(
                system["total_findings"] for system in systems
            ),
            "severity_counts": totals,
            "component_exposure": component_totals,
            "rating": (
                round(sum(ratings) / len(ratings), 1)
                if ratings
                else None
            ),
            "activity": {
                key: sum(
                    system["activity"][key] for system in systems
                )
                for key in ("new", "existing", "regressed", "resolved")
            },
        },
        "trend": [
            {"month": month, **values}
            for month, values in trend.items()
        ],
    }


def _group_lineages(
    applications: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    lineages: dict[str, list[dict[str, Any]]] = {}
    for application in applications:
        lineages.setdefault(lineage_key(application), []).append(application)
    return lineages


def _empty_trend(months: list[str]) -> dict[str, dict[str, Any]]:
    return {
        label: {
            "scans": 0,
            "new": 0,
            "existing": 0,
            "regressed": 0,
            "resolved": 0,
            "partial_scans": 0,
            "incomplete_scans": 0,
            "systems_with_severity_history": 0,
            "severity_counts": empty_severity_counts(),
            "severity_deltas": empty_severity_counts(),
        }
        for label in months
    }


def _comparison_for_scan(
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    baseline: list[dict[str, Any]] | None,
) -> tuple[dict[str, int], dict[str, int], bool, str]:
    incomplete = _is_incomplete_scan(scan)
    activity = _activity(findings, baseline)
    if incomplete and baseline is None:
        activity = {"new": 0, "existing": 0, "regressed": 0, "resolved": 0}
    elif incomplete:
        activity["resolved"] = 0
    deltas = _deltas(
        _counts(findings),
        _counts(baseline) if baseline is not None else None,
    )
    if incomplete:
        deltas = {key: max(value, 0) for key, value in deltas.items()}
    note = (
        "Incomplete scan: missing findings and lower severity counts are not treated as resolved or improved."
        if incomplete else ""
    )
    return activity, deltas, baseline is not None and not incomplete, note


def _record_scan_trend(
    scan: dict[str, Any],
    activity: dict[str, int],
    trend: dict[str, dict[str, Any]],
) -> None:
    month = _month_of(_scan_moment(scan))
    if month not in trend:
        return
    trend[month]["scans"] += 1
    for key, value in activity.items():
        trend[month][key] += value
    status = str(scan.get("status") or "").lower()
    if status == "partial":
        trend[month]["partial_scans"] += 1
    if _is_incomplete_scan(scan):
        trend[month]["incomplete_scans"] += 1


def _apply_lineage_scans_for_month(
    scans: list[dict[str, Any]],
    index: int,
    month: str,
    latest: dict[str, int] | None,
    trend: dict[str, dict[str, Any]],
) -> tuple[int, dict[str, int] | None]:
    while index < len(scans) and _month_of(_scan_moment(scans[index])) <= month:
        scan = scans[index]
        scan_month = _month_of(_scan_moment(scan))
        if not _is_incomplete_scan(scan):
            latest = _counts(scan.get("_findings") or [])
            if scan_month == month:
                _add_severity_deltas(trend[month], scan.get("_deltas") or {})
        index += 1
    return index, latest


def _add_severity_deltas(month: dict[str, Any], deltas: dict[str, int]) -> None:
    for key, value in deltas.items():
        month["severity_deltas"][key] += value


def _record_lineage_severity(month: dict[str, Any], latest: dict[str, int] | None) -> None:
    if latest is None:
        return
    month["systems_with_severity_history"] += 1
    for key, value in latest.items():
        month["severity_counts"][key] += value


def _aggregate_lineage_severity(
    scans: list[dict[str, Any]],
    trend: dict[str, dict[str, Any]],
) -> None:
    latest: dict[str, int] | None = None
    index = 0
    for month_name in sorted(trend):
        index, latest = _apply_lineage_scans_for_month(
            scans, index, month_name, latest, trend
        )
        _record_lineage_severity(trend[month_name], latest)


def _component_delta_for_scan(
    scan: dict[str, Any],
    baseline_scan: dict[str, Any] | None,
    incomplete: bool,
) -> dict[str, int | None] | None:
    if baseline_scan is None or incomplete:
        return None
    current = scan.get("component_exposure") or {}
    previous = baseline_scan.get("component_exposure") or {}
    if current.get("available") is not True or previous.get("available") is not True:
        return None
    return {
        key: (
            int(current[key]) - int(previous[key])
            if current.get(key) is not None and previous.get(key) is not None
            else None
        )
        for key in ("components", "vulnerabilities", "affected_components")
    }


def _prepare_lineage_scan(
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    baseline: list[dict[str, Any]] | None,
    baseline_scan: dict[str, Any] | None,
    trend: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    activity, deltas, comparable, note = _comparison_for_scan(scan, findings, baseline)
    _record_scan_trend(scan, activity, trend)
    scan["_findings"] = findings
    scan["_activity"] = activity
    scan["_previous"] = baseline
    scan["_deltas"] = deltas
    scan["_comparable"] = comparable
    scan["_coverage_note"] = note
    incomplete = _is_incomplete_scan(scan)
    scan["_baseline_scan"] = baseline_scan
    scan["_risk_score_delta"] = (
        int(scan.get("risk_score") or 0) - int(baseline_scan.get("risk_score") or 0)
        if baseline_scan is not None and not incomplete else None
    )
    scan["_component_delta"] = _component_delta_for_scan(scan, baseline_scan, incomplete)
    if incomplete:
        return baseline, baseline_scan
    return findings, scan


def _process_lineage(
    scans: list[dict[str, Any]],
    findings_for: Callable[[str], list[dict[str, Any]]],
    trend: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    scans.sort(key=_scan_moment)
    baseline: list[dict[str, Any]] | None = None
    baseline_scan: dict[str, Any] | None = None
    for scan in scans:
        findings = findings_for(str(scan.get("id") or ""))
        baseline, baseline_scan = _prepare_lineage_scan(
            scan, findings, baseline, baseline_scan, trend
        )
    _aggregate_lineage_severity(scans, trend)
    return _system_from_lineage(scans)

def _effective_latest_metrics(latest: dict[str, Any]) -> dict[str, Any]:
    current_findings = latest["_findings"]
    current_counts = _counts(current_findings)
    baseline = latest.get("_baseline_scan")
    if not _is_incomplete_scan(latest):
        return {
            "metrics_available": True,
            "risk_score": latest.get("risk_score", 0),
            "health": latest.get("health") or {},
            "maintainability": latest.get("maintainability"),
            "component_exposure": latest.get("component_exposure") or {"available": False},
            "severity_counts": current_counts,
            "total_findings": len(current_findings),
        }
    if baseline is None:
        return {
            "metrics_available": False,
            "risk_score": None,
            "health": {},
            "maintainability": None,
            "component_exposure": {"available": False},
            "severity_counts": current_counts,
            "total_findings": len(current_findings),
        }

    baseline_counts = _counts(baseline["_findings"])
    effective_counts = {
        key: max(current_counts.get(key, 0), baseline_counts.get(key, 0))
        for key in empty_severity_counts()
    }
    risk_score = max(
        int(latest.get("risk_score") or 0),
        int(baseline.get("risk_score") or 0),
    )
    return {
        "metrics_available": True,
        "risk_score": risk_score,
        "health": baseline.get("health") or {},
        "maintainability": baseline.get("maintainability"),
        "component_exposure": baseline.get("component_exposure") or {"available": False},
        "severity_counts": effective_counts,
        "total_findings": sum(effective_counts.values()),
    }


def _system_from_lineage(scans: list[dict[str, Any]]) -> dict[str, Any]:
    latest = scans[-1]
    metrics = _effective_latest_metrics(latest)
    return {
        "id": latest.get("id"),
        "name": latest.get("name"),
        "url": latest.get("url") or latest.get("final_url"),
        "platform": latest.get("platform", "Unknown"),
        "status": latest.get("status", "unknown"),
        "scan_date": _scan_moment(latest),
        "scan_count": len(scans),
        "history_start": _scan_moment(scans[0]),
        "history_end": _scan_moment(latest),
        "metrics_available": metrics["metrics_available"],
        "risk_score": metrics["risk_score"],
        "risk_grade": latest.get("risk_grade", ""),
        "health": metrics["health"],
        "maintainability": metrics["maintainability"],
        "risk_score_delta": latest["_risk_score_delta"],
        "component_exposure": latest.get("component_exposure") or {"available": False},
        "component_delta": latest["_component_delta"],
        "rating": rating_for(metrics["risk_score"]) if metrics["metrics_available"] else None,
        "total_findings": metrics["total_findings"],
        "severity_counts": metrics["severity_counts"],
        "severity_deltas": latest["_deltas"],
        "activity": latest["_activity"],
        "comparison_comparable": latest["_comparable"],
        "coverage_note": latest["_coverage_note"],
        "history": [
            {
                "id": scan.get("id"),
                "scan_date": _scan_moment(scan),
                "risk_score": scan.get("risk_score", 0),
                "health": scan.get("health") or {},
                "maintainability": scan.get("maintainability"),
                "total_findings": len(scan["_findings"]),
                "severity_counts": _counts(scan["_findings"]),
                "severity_deltas": scan["_deltas"],
                "activity": scan["_activity"],
                "status": scan.get("status", "unknown"),
                "comparable": scan["_comparable"],
                "coverage_note": scan["_coverage_note"],
                "risk_score_delta": scan["_risk_score_delta"],
                "component_exposure": scan.get("component_exposure") or {"available": False},
                "component_delta": scan["_component_delta"],
            }
            for scan in scans
        ],
    }


def _portfolio_severity_counts(
    systems: list[dict[str, Any]],
) -> dict[str, int]:
    totals = empty_severity_counts()
    for system in systems:
        for severity, count in system["severity_counts"].items():
            totals[severity] += count
    return totals



def _known_component_sum(items: list[dict[str, Any]], field: str) -> int:
    return sum(int(item[field]) for item in items if item.get(field) is not None)


def _portfolio_component_exposure(systems: list[dict[str, Any]]) -> dict[str, int]:
    """Aggregate known component inventory without treating unknown as zero."""
    available = [
        system["component_exposure"]
        for system in systems
        if (system.get("component_exposure") or {}).get("available") is True
    ]
    return {
        "systems_with_inventory": len(available),
        "systems_with_vulnerability_data": sum(
            item.get("vulnerabilities") is not None for item in available
        ),
        "components": _known_component_sum(available, "components"),
        "vulnerabilities": _known_component_sum(available, "vulnerabilities"),
        "affected_components": _known_component_sum(available, "affected_components"),
    }
