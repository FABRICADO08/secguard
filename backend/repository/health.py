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
    strengths: list[dict[str, Any]] | None = None,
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
            "strengths": strengths or [],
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


def _open_source_finding_penalty(finding: dict[str, Any]) -> tuple[float, dict[str, Any] | None]:
    rule = str(finding.get("rule_id") or "")
    severity = str(finding.get("severity") or "low")
    multiplier = (
        0.5 if rule == "REPO-DEP-001"
        else 0.6 if rule.startswith("REPO-LIC-") or rule in {
            "REPO-DEP-002", "REPO-DEP-003", "REPO-DEP-004"
        }
        else 0
    )
    impact = (
        1.5 if rule == "REPO-DEP-005"
        else _DEPENDENCY_PENALTY.get(severity, 3) * multiplier
    )
    if not impact:
        return 0.0, None
    return impact, {
        "label": str(finding.get("title") or rule),
        "rule_id": rule,
        "severity": severity,
        "impact": -round(impact, 2),
        "location": str(finding.get("location") or ""),
    }


def _open_source_penalties(
    findings: list[dict[str, Any]], freshness: dict[str, Any]
) -> tuple[float, list[dict[str, Any]], list[str]]:
    penalty = 0.0
    drivers = []
    limitations = []
    for finding in findings:
        impact, driver = _open_source_finding_penalty(finding)
        penalty += impact
        if driver:
            drivers.append(driver)
    index = freshness.get("freshness_index")
    if index is None:
        limitations.append(
            "Dependency freshness was not measurable; no freshness penalty was applied."
        )
    else:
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


def _source_security_limitations(coverage: dict[str, Any]) -> list[str]:
    source = coverage.get("source_security") or {}
    skipped = int(source.get("files_skipped") or 0)
    if not skipped:
        return []
    return [
        f"{skipped} source file(s) were skipped by the source-security size limit."
    ]


def _scan_status_limitations(status: str) -> tuple[list[str], list[str]]:
    if status not in {"unsupported", "failed", "cancelled"}:
        return [], []
    return (
        [f"Repository scan status is {status}; security analysis is incomplete."],
        [f"Repository scan status is {status}; dependency coverage is incomplete."],
    )


def _advisory_limitations(status: str) -> tuple[list[str], list[str]]:
    if status in {"available", "not_applicable"}:
        return [], []
    reason = f"Advisory coverage is {status or 'unknown'}."
    return [reason], [reason]


def _dependency_limitations(coverage: dict[str, Any]) -> list[str]:
    limitations = []
    unresolved = int(coverage.get("unresolved_dependencies") or 0)
    unsupported = int(coverage.get("unsupported_manifests") or 0)
    if unresolved:
        limitations.append(f"{unresolved} dependency version(s) could not be resolved.")
    if unsupported:
        limitations.append(f"{unsupported} unsupported manifest(s) were not fully analysed.")
    return limitations


def _coverage_limitations(coverage: dict[str, Any]) -> dict[str, list[str]]:
    details = coverage.get("coverage") or {}
    status = str(coverage.get("status") or "")
    advisory = str(details.get("advisory_status") or "")
    status_security, status_open = _scan_status_limitations(status)
    advisory_security, advisory_open = _advisory_limitations(advisory)
    return {
        "security": (
            _source_security_limitations(details)
            + status_security
            + advisory_security
        ),
        "open_source": (
            status_open
            + advisory_open
            + _dependency_limitations(details)
        ),
    }

def _security_aspect(
    findings: list[dict[str, Any]], limitations: list[str]
) -> dict[str, Any]:
    exploitable = [
        finding for finding in findings
        if finding.get("rule_id") in ("REPO-DEP-001", "REPO-SUP-001", "REPO-SUP-002")
        or str(finding.get("rule_id") or "").startswith(
            ("MXSEC-", "REPO-SEC-", "REPO-IAC-")
        )
    ]
    return _aspect(
        security_health(findings),
        status="partial" if limitations else "measured",
        limitations=limitations,
        drivers=_finding_drivers(exploitable),
        strengths=(
            [{"label": "No supported security findings detected."}]
            if not exploitable and not limitations else []
        ),
        formula=(
            "100 minus the aggregated risk score of repository, platform, "
            "code-security and IaC findings."
        ),
    )


def _open_source_strengths(
    freshness: dict[str, Any],
    drivers: list[dict[str, Any]],
    limitations: list[str],
) -> list[dict[str, Any]]:
    strengths = []
    if not drivers and not limitations:
        strengths.append({
            "label": "No dependency vulnerability, licence or maintenance penalties recorded."
        })
    index = freshness.get("freshness_index")
    if index is not None and float(index) >= 90:
        strengths.append({
            "label": f"Dependency freshness is strong ({float(index):.0f}%)."
        })
    return strengths


def _open_source_aspect(
    findings: list[dict[str, Any]],
    freshness: dict[str, Any],
    coverage: dict[str, Any],
    limitations: list[str],
) -> dict[str, Any]:
    penalty, drivers, measured_limits = _open_source_penalties(findings, freshness)
    details = coverage.get("coverage") or {}
    no_dependencies = (
        "dependencies" in details
        and int(details.get("dependencies") or 0) == 0
        and int(freshness.get("known") or 0) == 0
    )
    if no_dependencies:
        measured_limits = [
            item for item in measured_limits
            if not item.startswith("Dependency freshness was not measurable")
        ]
    all_limits = limitations + measured_limits
    return _aspect(
        100 - min(penalty, 100),
        status="partial" if all_limits else "measured",
        limitations=all_limits,
        drivers=drivers,
        strengths=_open_source_strengths(freshness, drivers, all_limits),
        formula=(
            "100 minus severity-weighted dependency, licence, maintenance "
            "and freshness penalties."
        ),
    )


def _maintainability_strengths(metrics: dict[str, Any]) -> list[dict[str, Any]]:
    strengths = []
    checks = (
        ("complex_code_ratio", lambda value: value <= 0.1, "Complex-code ratio is low."),
        ("duplication_ratio", lambda value: value <= 0.05, "Code duplication is low."),
        ("docstring_coverage", lambda value: value >= 0.8, "Documentation coverage is strong."),
        ("type_annotation_coverage", lambda value: value >= 0.8, "Type-annotation coverage is strong."),
    )
    for key, passes, label in checks:
        value = metrics.get(key)
        if value is not None and passes(float(value)):
            strengths.append({"label": label, "detail": f"{float(value):.1%}"})
    if metrics.get("has_readme"):
        strengths.append({"label": "Repository README is present."})
    if metrics.get("has_web_api") and metrics.get("api_specs"):
        strengths.append({"label": "Web API specification is present."})
    return strengths


def _maintainability_aspect(metrics: dict[str, Any]) -> dict[str, Any]:
    penalty, drivers, limitations = _maintainability_penalties(metrics)
    return _aspect(
        100 - penalty,
        status="partial" if limitations else "measured",
        limitations=limitations,
        drivers=drivers,
        strengths=_maintainability_strengths(metrics),
        formula=(
            "100 minus documented complexity, duplication, documentation "
            "and API-specification penalties."
        ),
    )


def _overall_aspect(aspects: dict[str, dict[str, Any]]) -> dict[str, Any]:
    weighted = sum(
        aspects[name]["score"] * weight
        for name, weight in WEIGHTS.items()
    )
    score = min(weighted, aspects["security"]["score"] + 20)
    limitations = [
        f"{name.replace('_', ' ').title()} score has partial coverage."
        for name, aspect in aspects.items()
        if aspect["status"] != "measured"
    ]
    drivers = [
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
    return _aspect(
        score,
        status="partial" if limitations else "measured",
        limitations=limitations,
        drivers=drivers,
        strengths=[
            {**strength, "dimension": name.replace("_", " ").title()}
            for name, aspect in aspects.items()
            for strength in aspect["explanation"].get("strengths", [])
        ][:10],
        formula=(
            "40% security + 30% open-source + 30% maintainability, "
            "capped at security score + 20."
        ),
    )


def health_summary(
    findings: list[dict[str, Any]],
    freshness: dict[str, Any],
    metrics: dict[str, Any],
    coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return scores, deterministic drivers and explicit measurement limitations."""
    coverage = coverage or {}
    limitations = _coverage_limitations(coverage)
    aspects = {
        "security": _security_aspect(findings, limitations["security"]),
        "open_source": _open_source_aspect(
            findings, freshness, coverage, limitations["open_source"]
        ),
        "maintainability": _maintainability_aspect(metrics),
    }
    return {
        "scoring_version": SCORING_VERSION,
        "overall": _overall_aspect(aspects),
        **aspects,
    }

def _measured_portfolio_aspects(
    systems: list[dict[str, Any]], name: str
) -> list[tuple[str, dict[str, Any]]]:
    measured = []
    for system in systems:
        health = system.get("health") or {}
        aspect = health.get(name) or {}
        score = aspect.get("score")
        if isinstance(score, (int, float)):
            measured.append((str(system.get("name") or "Unnamed system"), aspect))
    return measured


def _portfolio_dimension_limitations(
    systems: list[dict[str, Any]],
    name: str,
    measured: list[tuple[str, dict[str, Any]]],
) -> list[str]:
    limitations = []
    missing = len(systems) - len(measured)
    if missing:
        limitations.append(
            f"{missing} of {len(systems)} systems have no {name.replace('_', ' ')} score."
        )
    partial = any(aspect.get("status") != "measured" for _, aspect in measured)
    if partial:
        limitations.append("One or more contributing system scores have partial coverage.")
    return limitations


def _portfolio_dimension_evidence(
    measured: list[tuple[str, dict[str, Any]]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    drivers = []
    strengths = []
    for system_name, aspect in measured:
        explanation = aspect.get("explanation") or {}
        drivers.extend(
            {**driver, "system": system_name}
            for driver in explanation.get("drivers", [])
        )
        strengths.extend(
            {**strength, "system": system_name}
            for strength in explanation.get("strengths", [])
        )
    drivers.sort(key=lambda item: float(item.get("impact") or 0))
    return drivers[:10], strengths[:10]


def _portfolio_dimension(
    systems: list[dict[str, Any]], name: str
) -> dict[str, Any]:
    measured = _measured_portfolio_aspects(systems, name)
    scores = [int(aspect["score"]) for _, aspect in measured]
    if not scores:
        return _unavailable_portfolio_dimension(name)
    limitations = _portfolio_dimension_limitations(systems, name, measured)
    drivers, strengths = _portfolio_dimension_evidence(measured)
    return _aspect(
        sum(scores) / len(scores),
        status="partial" if limitations else "measured",
        limitations=limitations,
        drivers=drivers,
        strengths=strengths,
        formula=(
            f"Arithmetic mean of the latest measured {name.replace('_', ' ')} "
            f"scores across {len(scores)} of {len(systems)} systems."
        ),
    )


def _unavailable_portfolio_dimension(name: str) -> dict[str, Any]:
    label = name.replace("_", " ")
    return {
        "score": None,
        "grade": None,
        "stars": None,
        "status": "unavailable",
        "explanation": {
            "formula": f"No system has a measured {label} score.",
            "drivers": [],
            "strengths": [],
            "limitations": [f"No measured {label} scores are available."],
        },
    }


def _available_portfolio_dimensions(
    dimensions: dict[str, dict[str, Any]]
) -> list[tuple[str, float, float]]:
    return [
        (name, float(dimensions[name]["score"]), WEIGHTS[name])
        for name in WEIGHTS
        if dimensions[name]["score"] is not None
    ]


def _portfolio_overall_limitations(
    dimensions: dict[str, dict[str, Any]],
    available: list[tuple[str, float, float]],
) -> list[str]:
    partial = [
        f"{name.replace('_', ' ').title()} dimension is {dimensions[name]['status']}."
        for name, _, _ in available
        if dimensions[name]["status"] != "measured"
    ]
    unavailable = [
        f"{name.replace('_', ' ').title()} dimension is unavailable."
        for name in WEIGHTS
        if dimensions[name]["score"] is None
    ]
    return partial + unavailable


def _portfolio_overall_drivers(
    available: list[tuple[str, float, float]], weight_total: float
) -> list[dict[str, Any]]:
    return [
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


def _portfolio_overall(
    dimensions: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    available = _available_portfolio_dimensions(dimensions)
    if not available:
        return _unavailable_portfolio_dimension("overall")
    weight_total = sum(weight for _, _, weight in available)
    weighted = sum(score * weight for _, score, weight in available) / weight_total
    security_score = dimensions["security"]["score"]
    if security_score is not None:
        weighted = min(weighted, security_score + 20)
    limitations = _portfolio_overall_limitations(dimensions, available)
    return _aspect(
        weighted,
        status="partial" if limitations else "measured",
        limitations=limitations,
        drivers=_portfolio_overall_drivers(available, weight_total),
        strengths=[
            {**strength, "dimension": name.replace("_", " ").title()}
            for name in WEIGHTS
            for strength in dimensions[name]["explanation"].get("strengths", [])
        ][:10],
        formula=(
            "Weighted mean of available dimension averages (40% security, "
            "30% open source, 30% maintainability; weights renormalised when "
            "a dimension is unavailable), capped at security + 20."
        ),
    )


def _system_has_measured_health(system: dict[str, Any]) -> bool:
    health = system.get("health") or {}
    return any(
        isinstance((health.get(name) or {}).get("score"), (int, float))
        for name in WEIGHTS
    )


def portfolio_health(systems: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate latest per-system repository health without hiding missing scores."""
    dimensions = {
        name: _portfolio_dimension(systems, name)
        for name in WEIGHTS
    }
    return {
        **dimensions,
        "overall": _portfolio_overall(dimensions),
        "systems_total": len(systems),
        "systems_measured": sum(_system_has_measured_health(item) for item in systems),
        "scoring_version": SCORING_VERSION,
    }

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
