"""Evidence-based health dimensions for Mendix and OutSystems model scans.

This score is separate from generic URL/repository health. Unavailable or
partial model evidence is explicit and is never silently treated as healthy.
"""
from __future__ import annotations

from typing import Any

_SEVERITY_PENALTY = {
    "critical": 40,
    "high": 20,
    "medium": 8,
    "low": 3,
    "informational": 0,
}
_AREA_WEIGHT = {"analysed": 1.0, "partial": 0.5, "inventory_only": 0.25}
_DIMENSION_WEIGHTS = {
    "model_security": 0.5,
    "model_coverage": 0.3,
    "platform_compatibility": 0.2,
}


def _score(value: float) -> int:
    return round(min(100.0, max(0.0, value)))


def _security_dimension(findings: list[dict[str, Any]]) -> dict[str, Any]:
    drivers = []
    for finding in findings:
        severity = str(finding.get("severity") or "informational").lower()
        impact = _SEVERITY_PENALTY.get(severity, 0)
        if impact:
            drivers.append({
                "rule_id": str(finding.get("rule_id") or ""),
                "title": str(finding.get("title") or "Platform finding"),
                "severity": severity,
                "impact": -impact,
                "location": str(finding.get("location") or ""),
            })
    drivers.sort(key=lambda item: (item["impact"], item["rule_id"], item["location"]))
    return {
        "score": _score(100 + sum(item["impact"] for item in drivers)),
        "status": "measured",
        "formula": "100 minus the sum of severity penalties for platform-specific model findings (critical 40, high 20, medium 8, low 3).",
        "drivers": drivers[:10],
        "evidence_count": len(findings),
    }


def _unavailable_coverage(message: str, limitations: list[str] | None = None) -> dict[str, Any]:
    return {
        "score": None,
        "status": "unavailable",
        "formula": message,
        "analysed_areas": 0,
        "assessed_areas": 0,
        "limitations": limitations or [message],
    }


def _mendix_area_evidence(areas: dict[str, Any]):
    weighted = []
    limitations = []
    for name, raw in sorted(areas.items()):
        if not isinstance(raw, dict):
            continue
        status = str(raw.get("status") or "unknown").lower()
        if status == "not_present":
            continue
        weight = _AREA_WEIGHT.get(status)
        if weight is None:
            limitations.append(f"{name}: coverage status '{status}' is not recognised.")
            continue
        weighted.append((name, status, weight))
        limitations.extend(f"{name}: {str(item)}" for item in raw.get("limitations") or [])
    return weighted, limitations


def _mendix_coverage_score(weighted) -> int:
    return _score(100 * sum(item[2] for item in weighted) / len(weighted))


def _mendix_coverage(model: dict[str, Any]) -> dict[str, Any]:
    areas = model.get("model_area_coverage")
    if not isinstance(areas, dict) or not areas:
        return _unavailable_coverage(
            "No model-area coverage metadata was supplied.",
            ["The export contains no model-area coverage inventory."],
        )
    weighted, limitations = _mendix_area_evidence(areas)
    if not weighted:
        return _unavailable_coverage(
            "No present model areas could be scored.",
            limitations or ["No model areas were present in the export."],
        )
    return {
        "score": _mendix_coverage_score(weighted),
        "status": "partial" if limitations or any(item[1] != "analysed" for item in weighted) else "measured",
        "formula": "Mean model-area evidence weight: analysed=1.0, partial=0.5, inventory-only=0.25; not-present areas are excluded.",
        "analysed_areas": sum(item[1] == "analysed" for item in weighted),
        "assessed_areas": len(weighted),
        "limitations": limitations,
        "areas": [
            {"name": name, "status": state, "weight": weight}
            for name, state, weight in weighted
        ],
    }


def _outsystems_warnings(model: dict[str, Any], diagnostics: dict[str, Any]) -> tuple[list[str], int]:
    warnings = [str(item) for item in diagnostics.get("warnings") or []]
    modules = model.get("modules") if isinstance(model.get("modules"), list) else []
    if not modules:
        warnings.append("No modules were present in the normalized export.")
    return warnings, len(modules)


def _outsystems_diagnostic_state(model: dict[str, Any]):
    diagnostics = model.get("export_diagnostics")
    if not isinstance(diagnostics, dict):
        return None
    warnings, module_count = _outsystems_warnings(model, diagnostics)
    complete = str(diagnostics.get("status") or "") == "complete" and not warnings
    return diagnostics, warnings, module_count, complete


def _outsystems_coverage_counts(model: dict[str, Any]) -> dict[str, Any]:
    coverage = model.get("coverage") if isinstance(model.get("coverage"), dict) else {}
    return {
        "modules_complete": int(coverage.get("modules_complete") or 0),
        "modules_partial": int(coverage.get("modules_partial") or 0),
        "construct_counts": coverage.get("construct_counts") or {},
    }


def _outsystems_coverage(model: dict[str, Any]) -> dict[str, Any]:
    state = _outsystems_diagnostic_state(model)
    if state is None:
        return _unavailable_coverage(
            "No OutSystems export diagnostics were supplied.",
            ["The export did not identify its format or completeness."],
        )
    diagnostics, warnings, module_count, complete = state
    score = 100 if complete else 60 if module_count else None
    return {
        "score": score,
        "status": "measured" if complete else "partial" if module_count else "unavailable",
        "formula": "A complete, version-identified export with every supported module collection accounted for scores 100; missing/malformed collections score 60; exports without analyzable modules are unavailable.",
        "format_version": str(diagnostics.get("format_version") or ""),
        "modules": module_count,
        **_outsystems_coverage_counts(model),
        "limitations": warnings,
    }


def _coverage_dimension(platform: str, model: dict[str, Any]) -> dict[str, Any]:
    strategies = {
        "mendix": _mendix_coverage,
        "outsystems": _outsystems_coverage,
    }
    strategy = strategies.get(platform.lower())
    if strategy is None:
        return _unavailable_coverage(
            "Low-code model coverage is defined only for Mendix and OutSystems.",
            ["Unsupported low-code platform."],
        )
    return strategy(model)


def _mendix_version(model: dict[str, Any], provenance: dict[str, Any]) -> tuple[str, str]:
    build = provenance.get("mxbuild")
    build = build if isinstance(build, dict) else {}
    version = str(
        build.get("version")
        or provenance.get("studio_pro_version")
        or model.get("studio_pro_version")
        or ""
    )
    status = str(build.get("status") or provenance.get("build_status") or "")
    return version, status


def _missing_mendix_compatibility():
    return {
        "score": None,
        "status": "unavailable",
        "version": "",
        "formula": "Studio Pro/MxBuild compatibility cannot be scored without recorded version provenance.",
        "limitations": ["No Studio Pro or MxBuild version was recorded for this model export."],
    }


def _mendix_version_supported(version: str) -> bool:
    try:
        parts = tuple(int(item) for item in version.split(".")[:3])
    except ValueError:
        return False
    return len(parts) == 3 and parts >= (10, 0, 0)


def _mendix_compatibility_result(version: str, build_status: str) -> dict[str, Any]:
    supported = _mendix_version_supported(version)
    successful = build_status in {"", "build_succeeded", "analysis_completed", "supported"}
    measured = supported and successful
    limitations = [] if measured else [
        "Studio Pro version or MxBuild export is not within the supported successful boundary."
    ]
    return {
        "score": 100 if measured else 0,
        "status": "measured" if measured else "partial",
        "version": version,
        "build_status": build_status or "exported_model",
        "formula": "Studio Pro 10.0.0+ with a successful model export scores 100; unsupported versions or failed builds score 0.",
        "limitations": limitations,
    }


def _mendix_compatibility(model: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    version, build_status = _mendix_version(model, provenance)
    if not version:
        return _missing_mendix_compatibility()
    return _mendix_compatibility_result(version, build_status)


def _outsystems_compatibility_result(version: str, warnings: list[str]) -> dict[str, Any]:
    supported = version in {"legacy-unversioned", "1", "1.0"}
    complete = not warnings
    measured = supported and complete
    limitations = warnings or ([] if measured else [
        "OutSystems export compatibility or completeness is partial."
    ])
    return {
        "score": 100 if measured else 60 if supported else 0,
        "status": "measured" if measured else "partial",
        "version": version,
        "formula": "A supported JSON contract (legacy, 1 or 1.0) with complete export diagnostics scores 100; partial exports score 60.",
        "limitations": limitations,
    }


def _outsystems_compatibility(model: dict[str, Any]) -> dict[str, Any]:
    diagnostics = model.get("export_diagnostics")
    diagnostics = diagnostics if isinstance(diagnostics, dict) else {}
    version = str(diagnostics.get("format_version") or "")
    warnings = list(diagnostics.get("warnings") or [])
    if diagnostics.get("status") != "complete" and not warnings:
        warnings = ["OutSystems export diagnostics are not complete."]
    return _outsystems_compatibility_result(version, warnings)


def _compatibility_dimension(
    platform: str,
    model: dict[str, Any],
    provenance: dict[str, Any],
) -> dict[str, Any]:
    strategies = {
        "mendix": lambda: _mendix_compatibility(model, provenance),
        "outsystems": lambda: _outsystems_compatibility(model),
    }
    strategy = strategies.get(platform.lower())
    if strategy is None:
        return _unavailable_coverage(
            "No compatibility evidence for this platform.",
            ["Platform compatibility is not measurable."],
        )
    return strategy()


def _measured_dimensions(dimensions: dict[str, dict[str, Any]]):
    return [
        (name, item, _DIMENSION_WEIGHTS[name])
        for name, item in dimensions.items()
        if isinstance(item.get("score"), (int, float))
    ]


def _aggregate_limitations(dimensions: dict[str, dict[str, Any]]) -> list[str]:
    return [
        f"{name}: {detail}"
        for name, item in dimensions.items()
        for detail in item.get("limitations", [])
    ]


def _aggregate(dimensions: dict[str, dict[str, Any]]) -> dict[str, Any]:
    measurable = _measured_dimensions(dimensions)
    if not measurable:
        return {
            "score": None,
            "status": "unavailable",
            "formula": "No low-code health dimensions could be measured.",
            "limitations": ["A complete low-code health assessment is not available."],
        }
    total_weight = sum(weight for _name, _item, weight in measurable)
    weighted_score = sum(float(item["score"]) * weight for _name, item, weight in measurable)
    missing = [name for name, item in dimensions.items() if item.get("status") != "measured"]
    return {
        "score": _score(weighted_score / total_weight),
        "status": "partial" if missing else "measured",
        "formula": "Weighted mean of measured dimensions only: model security 50%, model coverage 30%, platform compatibility 20%; weights are renormalized when a dimension is unavailable.",
        "dimensions_unavailable_or_partial": missing,
        "limitations": _aggregate_limitations(dimensions),
    }


def _health_version(platform: str, model: dict[str, Any], provenance: dict[str, Any]) -> str:
    if platform.lower() == "mendix":
        return str(model.get("studio_pro_version") or provenance.get("studio_pro_version") or "")
    diagnostics = model.get("export_diagnostics")
    diagnostics = diagnostics if isinstance(diagnostics, dict) else {}
    return str(diagnostics.get("format_version") or "")


def _health_grade(score: int | None) -> str | None:
    if score is None:
        return None
    for threshold, grade in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= threshold:
            return grade
    return "F"


def _source_evidence(model: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    coverage = model.get("model_area_coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    return {
        "finding_count": len(findings),
        "rule_ids": sorted({
            str(item.get("rule_id") or "")
            for item in findings if item.get("rule_id")
        }),
        "model_coverage_keys": sorted(coverage),
        "export_diagnostics": model.get("export_diagnostics", {}),
    }


def _health_dimensions(
    platform: str,
    model: dict[str, Any],
    findings: list[dict[str, Any]],
    provenance: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    return {
        "model_security": _security_dimension(findings),
        "model_coverage": _coverage_dimension(platform, model),
        "platform_compatibility": _compatibility_dimension(platform, model, provenance),
    }


def low_code_health(
    platform: str,
    model: dict[str, Any] | None,
    findings: list[dict[str, Any]] | None,
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Calculate a separately-labelled low-code score and trace every input."""
    normalized_model = model if isinstance(model, dict) else {}
    normalized_findings = findings if isinstance(findings, list) else []
    source = provenance if isinstance(provenance, dict) else {}
    dimensions = _health_dimensions(platform, normalized_model, normalized_findings, source)
    aggregate = _aggregate(dimensions)
    return {
        "score_version": "low-code-health/1",
        "platform": platform,
        "comparison_group": f"{platform.lower()}:{_health_version(platform, normalized_model, source) or 'version-unverified'}",
        "score": aggregate["score"],
        "status": aggregate["status"],
        "grade": _health_grade(aggregate["score"]),
        "formula": aggregate["formula"],
        "dimensions": dimensions,
        "limitations": aggregate["limitations"],
        "comparison": {
            "allowed": aggregate["status"] == "measured",
            "rule": "Compare only measured results with the same platform and comparison_group.",
        },
        "source_evidence": _source_evidence(normalized_model, normalized_findings),
    }
