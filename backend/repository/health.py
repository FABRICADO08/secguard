"""Explainable repository health scoring with explicit coverage state."""

from __future__ import annotations

from statistics import median
from typing import Any

from backend.portfolio.summary import rating_for
from backend.risk.scoring import application_risk_score, finding_score

WEIGHTS = {"security": 0.4, "open_source": 0.3, "maintainability": 0.3}
_DEPENDENCY_PENALTY = {
    "critical": 25, "high": 15, "medium": 8, "low": 3, "informational": 0
}
SCORING_VERSION = "repository-health/2"


def grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _clamp(value: float) -> int:
    return round(min(max(value, 0.0), 100.0))


def _aspect(
    score: float,
    *,
    status: str = "measured",
    limitations: list[str] | None = None,
    drivers: list[dict[str, Any]] | None = None,
    formula: str = "",
) -> dict[str, Any]:
    value = _clamp(score)
    return {
        "score": value,
        "grade": grade(value),
        "stars": rating_for(100 - value),
        "status": status,
        "explanation": {
            "formula": formula,
            "drivers": drivers or [],
            "limitations": limitations or [],
        },
    }


def _finding_drivers(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ranked = sorted(
        findings,
        key=lambda item: -int(
            (item.get("risk") or {}).get("score")
            or 0
        ),
    )
    return [
        {
            "label": str(item.get("title") or item.get("rule_id") or "Security finding"),
            "rule_id": str(item.get("rule_id") or ""),
            "severity": str(item.get("severity") or "unknown"),
            "impact": -int(
                (item.get("risk") or {}).get("score")
                or finding_score(item.get("severity"), item.get("confidence"))
            ),
            "location": str(item.get("location") or ""),
        }
        for item in ranked[:5]
    ]


def security_health(findings: list[dict[str, Any]]) -> int:
    exploitable = [
        finding
        for finding in findings
        if finding.get("rule_id") in ("REPO-DEP-001", "REPO-SUP-001", "REPO-SUP-002")
        or str(finding.get("rule_id") or "").startswith(("MXSEC-", "REPO-SEC-", "REPO-IAC-"))
    ]
    return _clamp(100 - application_risk_score(exploitable))


def _open_source_penalties(
    findings: list[dict[str, Any]], freshness: dict[str, Any]
) -> tuple[float, list[dict[str, Any]], list[str]]:
    penalty = 0.0
    drivers: list[dict[str, Any]] = []
    limitations: list[str] = []
    for finding in findings:
        rule = str(finding.get("rule_id") or "")
        severity = str(finding.get("severity") or "low")
        impact = 0.0
        if rule == "REPO-DEP-001":
            impact = _DEPENDENCY_PENALTY.get(severity, 3) * 0.5
        elif rule.startswith("REPO-LIC-") or rule in (
            "REPO-DEP-002", "REPO-DEP-003", "REPO-DEP-004"
        ):
            impact = _DEPENDENCY_PENALTY.get(severity, 3) * 0.6
        elif rule == "REPO-DEP-005":
            impact = 1.5
        if impact:
            penalty += impact
            drivers.append({
                "label": str(finding.get("title") or rule),
                "rule_id": rule,
                "severity": severity,
                "impact": -round(impact, 2),
                "location": str(finding.get("location") or ""),
            })

    index = freshness.get("freshness_index")
    if index is not None:
        impact = max(0.0, (100 - float(index)) * 0.2)
        penalty += impact
        if impact:
            drivers.append({
                "label": "Dependency freshness",
                "rule_id": "FRESHNESS",
                "severity": "informational",
                "impact": -round(impact, 2),
                "location": "",
            })
    else:
        limitations.append("Dependency freshness was not measurable; no freshness penalty was applied.")
    drivers.sort(key=lambda item: item["impact"])
    return penalty, drivers[:10], limitations


def open_source_health(findings: list[dict[str, Any]], freshness: dict[str, Any]) -> int:
    penalty, _drivers, _limitations = _open_source_penalties(findings, freshness)
    return _clamp(100 - min(penalty, 100))


def _maintainability_penalties(
    metrics: dict[str, Any],
) -> tuple[float, list[dict[str, Any]], list[str]]:
    penalty = 0.0
    drivers: list[dict[str, Any]] = []
    limitations: list[str] = []

    def add(label: str, value: float, detail: str) -> None:
        nonlocal penalty
        if value > 0:
            penalty += value
            drivers.append({
                "label": label,
                "rule_id": "MAINTAINABILITY",
                "severity": "informational",
                "impact": -round(value, 2),
                "location": detail,
            })

    complex_ratio = metrics.get("complex_code_ratio")
    if complex_ratio is not None:
        add("Complex code", float(complex_ratio) * 60, f"{float(complex_ratio):.1%} complex-code ratio")
    else:
        limitations.append("Complex-code ratio was not measurable.")

    duplication = metrics.get("duplication_ratio")
    if duplication is not None:
        add("Code duplication", float(duplication) * 150, f"{float(duplication):.1%} duplication ratio")
    else:
        limitations.append("Duplication ratio was not measurable.")

    docstrings = metrics.get("docstring_coverage")
    if docstrings is not None:
        add("Docstring coverage", (1 - float(docstrings)) * 15, f"{float(docstrings):.1%} documented")
    else:
        limitations.append("Docstring coverage has no measurable denominator; it was excluded.")

    annotations = metrics.get("type_annotation_coverage")
    if annotations is not None:
        add("Type annotation coverage", (1 - float(annotations)) * 10, f"{float(annotations):.1%} annotated")
    else:
        limitations.append("Type-annotation coverage has no measurable denominator; it was excluded.")

    if not metrics.get("has_readme", True):
        add("Missing README", 5, "No repository README detected")
    if metrics.get("has_web_api") and not metrics.get("api_specs"):
        add("Missing API specification", 3, "Web API detected without an API specification")
    drivers.sort(key=lambda item: item["impact"])
    return penalty, drivers, limitations


def maintainability_health(metrics: dict[str, Any]) -> int:
    penalty, _drivers, _limitations = _maintainability_penalties(metrics)
    return _clamp(100 - penalty)


def _coverage_limitations(coverage: dict[str, Any]) -> dict[str, list[str]]:
    security: list[str] = []
    open_source: list[str] = []
    status = str(coverage.get("status") or "")
    details = coverage.get("coverage") or {}
    source = details.get("source_security") or {}
    if int(source.get("files_skipped") or 0):
        security.append(
            f"{int(source['files_skipped'])} source file(s) were skipped by the source-security size limit."
        )
    if status in {"unsupported", "failed", "cancelled"}:
        security.append(f"Repository scan status is {status}; the security score is based on incomplete analysis.")
        open_source.append(f"Repository scan status is {status}; dependency coverage is incomplete.")
    advisory = str(details.get("advisory_status") or "")
    if advisory not in {"available", "not_applicable"}:
        security.append(f"Advisory coverage is {advisory or 'unknown'}.")
        open_source.append(f"Advisory coverage is {advisory or 'unknown'}.")
    unresolved = int(details.get("unresolved_dependencies") or 0)
    if unresolved:
        open_source.append(f"{unresolved} dependency version(s) could not be resolved.")
    unsupported = int(details.get("unsupported_manifests") or 0)
    if unsupported:
        open_source.append(f"{unsupported} unsupported manifest(s) were not fully analysed.")
    return {"security": security, "open_source": open_source}


def health_summary(
    findings: list[dict[str, Any]],
    freshness: dict[str, Any],
    metrics: dict[str, Any],
    coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return scores, deterministic drivers and explicit measurement limitations."""
    coverage = coverage or {}
    coverage_limits = _coverage_limitations(coverage)

    exploitable = [
        finding
        for finding in findings
        if finding.get("rule_id") in ("REPO-DEP-001", "REPO-SUP-001", "REPO-SUP-002")
        or str(finding.get("rule_id") or "").startswith(("MXSEC-", "REPO-SEC-", "REPO-IAC-"))
    ]
    security_score = security_health(findings)
    security_status = "partial" if coverage_limits["security"] else "measured"
    security = _aspect(
        security_score,
        status=security_status,
        limitations=coverage_limits["security"],
        drivers=_finding_drivers(exploitable),
        formula="100 minus the aggregated risk score of repository, platform, code-security and IaC findings.",
    )

    open_penalty, open_drivers, open_limits = _open_source_penalties(findings, freshness)
    coverage_metrics = coverage.get("coverage") or {}
    if (
        "dependencies" in coverage_metrics
        and int(coverage_metrics.get("dependencies") or 0) == 0
        and int(freshness.get("known") or 0) == 0
    ):
        open_limits = [
            item for item in open_limits
            if not item.startswith("Dependency freshness was not measurable")
        ]
    open_limits = coverage_limits["open_source"] + open_limits
    open_source = _aspect(
        100 - min(open_penalty, 100),
        status="partial" if open_limits else "measured",
        limitations=open_limits,
        drivers=open_drivers,
        formula="100 minus severity-weighted dependency, licence, maintenance and freshness penalties.",
    )

    maintain_penalty, maintain_drivers, maintain_limits = _maintainability_penalties(metrics)
    maintainability = _aspect(
        100 - maintain_penalty,
        status="partial" if maintain_limits else "measured",
        limitations=maintain_limits,
        drivers=maintain_drivers,
        formula="100 minus documented complexity, duplication, documentation and API-specification penalties.",
    )

    aspects = {
        "security": security,
        "open_source": open_source,
        "maintainability": maintainability,
    }
    weighted = sum(aspects[name]["score"] * weight for name, weight in WEIGHTS.items())
    overall_score = min(weighted, security_score + 20)
    overall_limits = [
        f"{name.replace('_', ' ').title()} score has partial coverage."
        for name, aspect in aspects.items()
        if aspect["status"] != "measured"
    ]
    overall_drivers = [
        {
            "label": name.replace("_", " ").title(),
            "rule_id": name.upper(),
            "severity": "informational",
            "impact": round((aspect["score"] - 100) * WEIGHTS[name], 2),
            "location": f"Weight {WEIGHTS[name]:.0%}",
        }
        for name, aspect in aspects.items()
        if aspect["score"] != 100
    ]
    overall = _aspect(
        overall_score,
        status="partial" if overall_limits else "measured",
        limitations=overall_limits,
        drivers=overall_drivers,
        formula="40% security + 30% open-source + 30% maintainability, capped at security score + 20.",
    )
    return {
        "scoring_version": SCORING_VERSION,
        "overall": overall,
        **aspects,
    }



def portfolio_health(systems: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate latest per-system repository health without hiding missing scores."""
    aspects = ("security", "open_source", "maintainability")
    total = len(systems)
    result: dict[str, Any] = {}
    for name in aspects:
        measured = [
            (str(item.get("name") or "Unnamed system"), (item.get("health") or {}).get(name) or {})
            for item in systems
            if isinstance((item.get("health") or {}).get(name), dict)
            and isinstance((item.get("health") or {}).get(name, {}).get("score"), (int, float))
        ]
        values = [int(item["score"]) for _, item in measured]
        limitations = []
        if len(values) < total:
            limitations.append(f"{total - len(values)} of {total} systems have no {name.replace('_', ' ')} score.")
        if any(item.get("status") != "measured" for _, item in measured):
            limitations.append("One or more contributing system scores have partial coverage.")
        drivers = []
        for system_name, aspect in measured:
            for driver in (aspect.get("explanation") or {}).get("drivers", []):
                drivers.append({**driver, "system": system_name})
        drivers.sort(key=lambda item: float(item.get("impact") or 0))
        if values:
            result[name] = _aspect(
                sum(values) / len(values),
                status="partial" if limitations else "measured",
                limitations=limitations,
                drivers=drivers[:10],
                formula=f"Arithmetic mean of the latest measured {name.replace('_', ' ')} scores across {len(values)} of {total} systems.",
            )
        else:
            result[name] = {
                "score": None, "grade": None, "stars": None, "status": "unavailable",
                "explanation": {
                    "formula": f"No system has a measured {name.replace('_', ' ')} score.",
                    "drivers": [], "limitations": [f"No measured {name.replace('_', ' ')} scores are available."],
                },
            }

    available = [
        (name, result[name]["score"], WEIGHTS[name])
        for name in aspects
        if result[name]["score"] is not None
    ]
    if not available:
        result["overall"] = {
            "score": None, "grade": None, "stars": None, "status": "unavailable",
            "explanation": {
                "formula": "Overall health is unavailable because no dimension has a measured score.",
                "drivers": [], "limitations": ["No measured system health scores are available."],
            },
        }
    else:
        weight_total = sum(weight for _, _, weight in available)
        weighted = sum(score * weight for _, score, weight in available) / weight_total
        security_score = result["security"]["score"]
        if security_score is not None:
            weighted = min(weighted, security_score + 20)
        limitations = [
            f"{name.replace('_', ' ').title()} dimension is {result[name]['status']}."
            for name, _, _ in available
            if result[name]["status"] != "measured"
        ]
        limitations.extend(
            f"{name.replace('_', ' ').title()} dimension is unavailable."
            for name in aspects
            if result[name]["score"] is None
        )
        drivers = [
            {
                "label": name.replace("_", " ").title(),
                "rule_id": name.upper(),
                "severity": "informational",
                "impact": round((score - 100) * weight / weight_total, 2),
                "location": f"Weight {weight / weight_total:.0%}",
            }
            for name, score, weight in available
            if score != 100
        ]
        result["overall"] = _aspect(
            weighted,
            status="partial" if limitations else "measured",
            limitations=limitations,
            drivers=drivers,
            formula="Weighted mean of available dimension averages (40% security, 30% open source, 30% maintainability; weights renormalised when a dimension is unavailable), capped at security + 20.",
        )
    result["systems_total"] = total
    result["systems_measured"] = sum(
        any(
            isinstance((item.get("health") or {}).get(name), dict)
            and isinstance((item.get("health") or {}).get(name, {}).get("score"), (int, float))
            for name in aspects
        )
        for item in systems
    )
    result["scoring_version"] = SCORING_VERSION
    return result


def benchmark(scores: dict[str, int]) -> dict[str, dict[str, Any]]:
    """Percentile rank and distance from the portfolio median per repository."""
    if not scores:
        return {}
    values = sorted(scores.values())
    middle = median(values)
    return {
        key: {
            "percentile": round(100 * sum(1 for value in values if value <= score) / len(values)),
            "delta_from_median": round(score - middle, 1),
            "portfolio_median": middle,
        }
        for key, score in scores.items()
    }
