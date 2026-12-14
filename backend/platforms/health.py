"""Evidence-based health dimensions for Mendix and OutSystems model scans.

This score is intentionally separate from generic URL/repository health.
Unavailable runtime or model evidence remains unavailable/partial rather
than receiving an invented perfect score.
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
_AREA_WEIGHT = {
    "analysed": 1.0,
    "partial": 0.5,
    "inventory_only": 0.25,
}


def _score(value: float) -> int:
    return round(min(100.0, max(0.0, value)))


def _security_dimension(findings: list[dict[str, Any]]) -> dict[str, Any]:
    penalty = 0
    drivers = []
    for finding in findings:
        severity = str(finding.get("severity") or "informational").lower()
        impact = _SEVERITY_PENALTY.get(severity, 0)
        if not impact:
            continue
        penalty += impact
        drivers.append({
            "rule_id": str(finding.get("rule_id") or ""),
            "title": str(finding.get("title") or "Platform finding"),
            "severity": severity,
            "impact": -impact,
            "location": str(finding.get("location") or ""),
        })
    drivers.sort(key=lambda item: (item["impact"], item["rule_id"], item["location"]))
    return {
        "score": _score(100 - penalty),
        "status": "measured",
        "formula": "100 minus the sum of severity penalties for platform-specific model findings (critical 40, high 20, medium 8, low 3).",
        "drivers": drivers[:10],
        "evidence_count": len(findings),
    }


def _mendix_coverage(model: dict[str, Any]) -> dict[str, Any]:
    areas = model.get("model_area_coverage")
    if not isinstance(areas, dict) or not areas:
        return {
            "score": None,
            "status": "unavailable",
            "formula": "No model-area coverage metadata was supplied.",
            "analysed_areas": 0,
            "assessed_areas": 0,
            "limitations": ["The export contains no model-area coverage inventory."],
        }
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
        for item in raw.get("limitations") or []:
            limitations.append(f"{name}: {str(item)}")
    if not weighted:
        return {
            "score": None,
            "status": "unavailable",
            "formula": "No present model areas could be scored.",
            "analysed_areas": 0,
            "assessed_areas": 0,
            "limitations": limitations or ["No model areas were present in the export."],
        }
    score = _score(100 * sum(item[2] for item in weighted) / len(weighted))
    status = "partial" if limitations or any(item[1] != "analysed" for item in weighted) else "measured"
    return {
        "score": score,
        "status": status,
        "formula": "Mean model-area evidence weight: analysed=1.0, partial=0.5, inventory-only=0.25; not-present areas are excluded.",
        "analysed_areas": sum(item[1] == "analysed" for item in weighted),
        "assessed_areas": len(weighted),
        "limitations": limitations,
        "areas": [
            {"name": name, "status": state, "weight": weight}
            for name, state, weight in weighted
        ],
    }


def _outsystems_coverage(model: dict[str, Any]) -> dict[str, Any]:
    diagnostics = model.get("export_diagnostics")
    if not isinstance(diagnostics, dict):
        return {
            "score": None,
            "status": "unavailable",
            "formula": "No OutSystems export diagnostics were supplied.",
            "limitations": ["The export did not identify its format or completeness."],
        }
    state = str(diagnostics.get("status") or "unknown")
    warnings = [str(item) for item in diagnostics.get("warnings") or []]
    modules = model.get("modules") if isinstance(model.get("modules"), list) else []
    if not modules:
        warnings.append("No modules were present in the normalized export.")
    complete = state == "complete" and not warnings and bool(modules)
    return {
        "score": 100 if complete else 60 if modules else None,
        "status": "measured" if complete else "partial" if modules else "unavailable",
        "formula": "A complete, version-identified export with recognized modules scores 100; partial diagnostics score 60; exports without analyzable modules are unavailable.",
        "format_version": str(diagnostics.get("format_version") or ""),
        "modules": len(modules),
        "limitations": warnings,
    }


def _coverage_dimension(platform: str, model: dict[str, Any]) -> dict[str, Any]:
    if platform.lower() == "mendix":
        return _mendix_coverage(model)
    if platform.lower() == "outsystems":
        return _outsystems_coverage(model)
    return {
        "score": None,
        "status": "unavailable",
        "formula": "Low-code model coverage is defined only for Mendix and OutSystems.",
        "limitations": ["Unsupported low-code platform."],
    }


def _compatibility_dimension(
    platform: str,
    model: dict[str, Any],
    provenance: dict[str, Any],
) -> dict[str, Any]:
    if platform.lower() == "mendix":
        build = provenance.get("mxbuild") if isinstance(provenance.get("mxbuild"), dict) else {}
        version = str(
            build.get("version")
            or provenance.get("studio_pro_version")
            or model.get("studio_pro_version")
            or ""
        )
        build_status = str(build.get("status") or provenance.get("build_status") or "")
        if not version:
            return {
                "score": None,
                "status": "unavailable",
                "version": "",
                "formula": "Studio Pro/MxBuild compatibility cannot be scored without recorded version provenance.",
                "limitations": ["No Studio Pro or MxBuild version was recorded for this model export."],
            }
        try:
            parts = tuple(int(item) for item in version.split(".")[:3])
        except ValueError:
            parts = ()
        supported = len(parts) == 3 and parts >= (10, 0, 0)
        successful = build_status in {"", "build_succeeded", "analysis_completed", "supported"}
        return {
            "score": 100 if supported and successful else 0,
            "status": "measured" if supported and successful else "partial",
            "version": version,
            "build_status": build_status or "exported_model",
            "formula": "Studio Pro 10.0.0+ with a successful model export scores 100; unsupported versions or failed builds score 0.",
            "limitations": [] if supported and successful else ["Studio Pro version or MxBuild export is not within the supported successful boundary."],
        }
    if platform.lower() == "outsystems":
        diagnostics = model.get("export_diagnostics") or {}
        version = str(diagnostics.get("format_version") or "")
        supported = version in {"legacy-unversioned", "1", "1.0"}
        complete = diagnostics.get("status") == "complete"
        return {
            "score": 100 if supported and complete else 60 if supported else 0,
            "status": "measured" if supported and complete else "partial",
            "version": version,
            "formula": "A supported JSON contract (legacy, 1 or 1.0) with complete export diagnostics scores 100; partial exports score 60.",
            "limitations": [] if supported and complete else list(diagnostics.get("warnings") or ["OutSystems export compatibility or completeness is partial."]),
        }
    return {
        "score": None,
        "status": "unavailable",
        "version": "",
        "formula": "No compatibility evidence for this platform.",
        "limitations": ["Platform compatibility is not measurable."],
    }


def _aggregate(dimensions: dict[str, dict[str, Any]]) -> dict[str, Any]:
    weights = {"model_security": 0.5, "model_coverage": 0.3, "platform_compatibility": 0.2}
    measurable = [
        (name, item, weights[name])
        for name, item in dimensions.items()
        if isinstance(item.get("score"), (int, float))
    ]
    if not measurable:
        return {
            "score": None,
            "status": "unavailable",
            "formula": "No low-code health dimensions could be measured.",
            "limitations": ["A complete low-code health assessment is not available."],
        }
    total_weight = sum(weight for _name, _item, weight in measurable)
    score = _score(sum(float(item["score"]) * weight for _name, item, weight in measurable) / total_weight)
    missing = [name for name, item in dimensions.items() if item.get("status") != "measured"]
    limitations = [
        f"{name}: {detail}"
        for name, item in dimensions.items()
        for detail in item.get("limitations", [])
    ]
    return {
        "score": score,
        "status": "partial" if missing else "measured",
        "formula": "Weighted mean of measured dimensions only: model security 50%, model coverage 30%, platform compatibility 20%; weights are renormalized when a dimension is unavailable.",
        "dimensions_unavailable_or_partial": missing,
        "limitations": limitations,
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
    dimensions = {
        "model_security": _security_dimension(normalized_findings),
        "model_coverage": _coverage_dimension(platform, normalized_model),
        "platform_compatibility": _compatibility_dimension(platform, normalized_model, source),
    }
    aggregate = _aggregate(dimensions)
    version = (
        str(normalized_model.get("studio_pro_version") or source.get("studio_pro_version") or "")
        if platform.lower() == "mendix"
        else str((normalized_model.get("export_diagnostics") or {}).get("format_version") or "")
    )
    return {
        "score_version": "low-code-health/1",
        "platform": platform,
        "comparison_group": f"{platform.lower()}:{version or 'version-unverified'}",
        "score": aggregate["score"],
        "status": aggregate["status"],
        "grade": (
            "A" if aggregate["score"] is not None and aggregate["score"] >= 90 else
            "B" if aggregate["score"] is not None and aggregate["score"] >= 80 else
            "C" if aggregate["score"] is not None and aggregate["score"] >= 70 else
            "D" if aggregate["score"] is not None and aggregate["score"] >= 60 else
            "F" if aggregate["score"] is not None else None
        ),
        "formula": aggregate["formula"],
        "dimensions": dimensions,
        "limitations": aggregate["limitations"],
        "comparison": {
            "allowed": aggregate["status"] == "measured",
            "rule": "Compare only measured results with the same platform and comparison_group.",
        },
        "source_evidence": {
            "finding_count": len(normalized_findings),
            "rule_ids": sorted({str(item.get("rule_id") or "") for item in normalized_findings if item.get("rule_id")}),
            "model_coverage_keys": sorted((normalized_model.get("model_area_coverage") or {}).keys()),
            "export_diagnostics": normalized_model.get("export_diagnostics", {}),
        },
    }
