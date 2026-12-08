from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from backend.recommendations.generic import aggregate_priority, build_guidance
from backend.recommendations.mendix import mendix_guidance
from backend.risk.confidence import confidence_multiplier, normalize_confidence
from backend.risk.severity import highest_severity, normalize_severity, severity_rank


def _group_key(finding: dict[str, Any]) -> tuple[str, str]:
    rule_id = str(finding.get("rule_id") or "UNKNOWN")
    action = str(finding.get("recommendation") or "").strip()
    if action:
        return rule_id, action
    rationale = str(finding.get("description") or finding.get("title") or "").strip()
    return rule_id, f"__guidance_unavailable__:{rationale}"


def _guidance_for(finding: dict[str, Any]) -> dict[str, Any]:
    if str(finding.get("platform") or "") == "Mendix":
        return mendix_guidance(finding)
    return build_guidance(finding)


def _new_entry(finding: dict[str, Any]) -> dict[str, Any]:
    guidance = _guidance_for(finding)
    return {
        "rule_id": str(finding.get("rule_id") or "UNKNOWN"),
        "recommendation": guidance["action"],
        **guidance,
        "category": str(finding.get("category") or ""),
        "severity": normalize_severity(finding.get("severity")),
        "confidence": normalize_confidence(finding.get("confidence")),
        "finding_count": 0,
        "finding_ids": [],
        "affected_scope": {"count": 0, "locations": [], "locations_omitted": 0},
        "rationales": [],
        "_findings": [],
    }


def _merge_finding(entry: dict[str, Any], finding: dict[str, Any]) -> None:
    entry["finding_count"] += 1
    finding_id = finding.get("id")
    if finding_id:
        entry["finding_ids"].append(finding_id)
    location = str(finding.get("location") or "").strip()
    if location and location not in entry["affected_scope"]["locations"]:
        entry["affected_scope"]["locations"].append(location)
    rationale = str(finding.get("description") or "").strip()
    if rationale and rationale not in entry["rationales"]:
        entry["rationales"].append(rationale)
    entry["references"] = list(dict.fromkeys(
        [*entry["references"], *(finding.get("references") or [])]
    ))
    entry["severity"] = highest_severity([entry["severity"], finding.get("severity")])
    confidence = normalize_confidence(finding.get("confidence"))
    if confidence_multiplier(confidence) > confidence_multiplier(entry["confidence"]):
        entry["confidence"] = confidence
    entry["_findings"].append(finding)


def _finalize(entry: dict[str, Any]) -> dict[str, Any]:
    locations = entry["affected_scope"]["locations"]
    priority, score, factors = aggregate_priority(entry["_findings"], len(locations))
    entry["priority"] = priority
    entry["priority_score"] = score
    entry["priority_factors"] = factors
    entry["affected_scope"] = {
        "count": len(locations),
        "finding_count": entry["finding_count"],
        "locations": locations[:50],
        "locations_omitted": max(0, len(locations) - 50),
    }
    entry["impact"]["level"] = entry["severity"]
    if len(entry["rationales"]) > 1:
        entry["rationale"] = " ".join(entry["rationales"])
    entry["guidance_basis"] = (
        "heuristic" if any(
            normalize_confidence(item.get("confidence")) == "tentative"
            for item in entry["_findings"]
        ) else entry["guidance_basis"]
    )
    entry.pop("priority_inputs", None)
    entry.pop("_findings", None)
    return entry


def build_recommendations(
    findings: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build a prioritized, structured remediation list without hiding gaps."""
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in findings:
        key = _group_key(finding)
        entry = grouped.setdefault(key, _new_entry(finding))
        _merge_finding(entry, finding)
    recommendations = [_finalize(entry) for entry in grouped.values()]
    return sorted(
        recommendations,
        key=lambda entry: (
            -entry["priority_score"],
            not entry["priority_factors"]["remediation_available"],
            -severity_rank(entry["severity"]),
            -entry["finding_count"],
            entry["rule_id"],
        ),
    )
