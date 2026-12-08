"""Deterministic, explainable remediation recommendations."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from backend.recommendations.generic import generic_guidance
from backend.recommendations.mendix import mendix_guidance
from backend.recommendations.verification import verification_guidance
from backend.risk.confidence import normalize_confidence
from backend.risk.scoring import finding_score
from backend.risk.severity import severity_rank


_CRITICALITY_BONUS = {"low": 0, "medium": 4, "high": 8, "critical": 10}
_PRIORITY_BANDS = (
    (90, "P0", "Immediate"),
    (70, "P1", "High"),
    (45, "P2", "Normal"),
    (0, "P3", "Low"),
)
_SCOPE_FIELDS = (
    "asset", "component", "package", "module", "entity",
    "microflow", "page", "endpoint", "resource", "file",
)


def _evidence(finding: dict[str, Any]) -> dict[str, Any]:
    value = finding.get("evidence")
    return value if isinstance(value, dict) else {}


def _risk_score(finding: dict[str, Any]) -> int:
    risk = finding.get("risk")
    if isinstance(risk, dict) and risk.get("score") is not None:
        try:
            return max(0, min(100, int(risk["score"])))
        except (TypeError, ValueError):
            pass
    return max(
        0,
        min(100, int(finding_score(finding.get("severity"), finding.get("confidence")))),
    )


def _public_exposure(evidence: dict[str, Any]) -> tuple[bool, list[str]]:
    exposure = evidence.get("exposure")
    nested = exposure if isinstance(exposure, dict) else {}
    flags = (
        "publicly_accessible", "public_access", "public", "is_public",
        "internet_exposed", "external_access", "anonymous",
        "anonymous_access", "anonymous_allowed",
    )
    signals = [
        key for key in flags
        if evidence.get(key) is True or nested.get(key) is True
    ]
    roles = evidence.get("roles") or evidence.get("granted_roles") or []
    role_items = roles if isinstance(roles, list) else []
    for role in role_items:
        name = role.get("name", "") if isinstance(role, dict) else str(role)
        if str(name).strip().casefold() in {"anonymous", "everyone", "public"}:
            signals.append("broad_role:" + str(name))
    return bool(signals), signals


def _asset_criticality(evidence: dict[str, Any]) -> tuple[str | None, int]:
    value = str(
        evidence.get("asset_criticality")
        or evidence.get("business_criticality")
        or ""
    ).strip().lower()
    if value not in _CRITICALITY_RANK:
        return None, 0
    return value, _CRITICALITY_BONUS[value]


def _priority_band(score: int) -> tuple[str, str]:
    for threshold, priority, label in _PRIORITY_BANDS:
        if score >= threshold:
            return priority, label
    return "P3", "Low"


def _priority_details(
    finding: dict[str, Any], remediation_available: bool
) -> dict[str, Any]:
    evidence = _evidence(finding)
    risk_score = _risk_score(finding)
    exposed, exposure_signals = _public_exposure(evidence)
    criticality, criticality_bonus = _asset_criticality(evidence)
    exposure_bonus = 10 if exposed else 0
    remediation_bonus = 5 if remediation_available else 0
    score = min(100, risk_score + exposure_bonus + criticality_bonus + remediation_bonus)
    priority, label = _priority_band(score)
    reasons = [f"{str(finding.get('severity') or 'unknown').title()} severity"]
    reasons.append(f"{normalize_confidence(finding.get('confidence'))} confidence")
    if exposed:
        reasons.append("explicit public or anonymous exposure")
    if criticality:
        reasons.append(f"{criticality} asset criticality")
    if remediation_available:
        reasons.append("reviewed remediation available")
    return {
        "priority": priority,
        "priority_label": label,
        "priority_score": score,
        "priority_reasons": reasons,
        "priority_factors": {
            "risk_score": risk_score,
            "severity": str(finding.get("severity") or "unknown"),
            "confidence": normalize_confidence(finding.get("confidence")),
            "exposure": {"confirmed": exposed, "signals": exposure_signals, "bonus": exposure_bonus},
            "asset_criticality": {"value": criticality, "bonus": criticality_bonus},
            "remediation_available": remediation_available,
            "remediation_bonus": remediation_bonus,
        },
    }


def _safe_links(finding: dict[str, Any]) -> list[dict[str, str]]:
    links = []
    seen = set()
    references = finding.get("references") or []
    if isinstance(references, str):
        references = [references]
    for reference in references:
        if isinstance(reference, dict):
            value = str(reference.get("url") or "").strip()
            label = str(reference.get("title") or "")
        else:
            value = str(reference or "").strip()
            label = ""
        try:
            parsed = urlsplit(value)
            parsed.port
        except ValueError:
            continue
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or value in seen:
            continue
        seen.add(value)
        links.append({
            "url": value,
            "label": label or parsed.hostname,
            "source": "finding-reference",
        })
    return links


def _affected_scope(finding: dict[str, Any]) -> dict[str, Any]:
    evidence = _evidence(finding)
    scope = {
        key: str(evidence[key])
        for key in _SCOPE_FIELDS
        if evidence.get(key) not in (None, "")
    }
    if finding.get("platform"):
        scope["platform"] = str(finding["platform"])
    if finding.get("location"):
        scope["location"] = str(finding["location"])
    return scope


def _finding_guidance(finding: dict[str, Any]) -> dict[str, Any]:
    rule_id = str(finding.get("rule_id") or "")
    platform = str(finding.get("platform") or "").casefold()
    if rule_id.startswith("MXSEC-") or platform == "mendix":
        return mendix_guidance(finding)
    return generic_guidance(finding)


def _recommendation(finding: dict[str, Any]) -> dict[str, Any]:
    guidance = _finding_guidance(finding)
    verification = verification_guidance(finding)
    priority = _priority_details(
        finding,
        remediation_available=guidance["guidance_status"] == "actionable",
    )
    evidence = _evidence(finding)
    impact = {
        "severity": str(finding.get("severity") or "unknown"),
        "risk_score": priority["priority_factors"]["risk_score"],
        "business_impact": guidance.get("business_impact"),
    }
    effort = guidance.get("effort")
    return {
        "rule_id": str(finding.get("rule_id") or "UNKNOWN"),
        "title": str(finding.get("title") or "Security finding"),
        "description": str(finding.get("description") or ""),
        "category": str(finding.get("category") or "security"),
        "severity": str(finding.get("severity") or "unknown"),
        "recommendation": guidance.get("action") or "",
        "action": guidance.get("action"),
        "guidance_status": guidance["guidance_status"],
        "guidance_source": guidance.get("guidance_source"),
        "guidance_unavailable_reason": guidance.get("guidance_unavailable_reason"),
        "smallest_safe_fix": guidance.get("smallest_safe_fix"),
        "smallest_safe_fix_count": int(bool(guidance.get("smallest_safe_fix"))),
        "smallest_safe_fix_status": guidance.get("smallest_safe_fix_status"),
        "smallest_safe_fix_unavailable_reason": guidance.get("smallest_safe_fix_unavailable_reason"),
        "verification_step": verification,
        "guidance_links": _safe_links(finding),
        "effort": effort,
        "effort_status": "evidence-based" if effort else "not-estimated",
        "effort_unavailable_reason": (
            None if effort else "No reviewed effort estimate is present in the rule evidence."
        ),
        "impact": impact,
        "affected_scope": [_affected_scope(finding)],
        "finding_ids": [str(finding["id"])] if finding.get("id") else [],
        "finding_count": 1,
        **priority,
    }


def _merge_recommendation(target: dict[str, Any], incoming: dict[str, Any]) -> None:
    target["finding_count"] += incoming["finding_count"]
    target["smallest_safe_fix_count"] += incoming["smallest_safe_fix_count"]
    target["finding_ids"] = sorted(set(target["finding_ids"] + incoming["finding_ids"]))
    target["affected_scope"] = list({
        tuple(sorted(scope.items())): scope
        for scope in target["affected_scope"] + incoming["affected_scope"]
    }.values())
    target["guidance_links"] = list({
        link["url"]: link
        for link in target["guidance_links"] + incoming["guidance_links"]
    }.values())
    target["priority_reasons"] = list(dict.fromkeys(
        target["priority_reasons"] + incoming["priority_reasons"]
    ))
    if incoming["priority_score"] > target["priority_score"]:
        target.update({
            "priority": incoming["priority"],
            "priority_label": incoming["priority_label"],
            "priority_score": incoming["priority_score"],
            "priority_factors": incoming["priority_factors"],
        })
    current_fix = target.get("smallest_safe_fix")
    next_fix = incoming.get("smallest_safe_fix")
    fixes = target.setdefault("smallest_safe_fixes", [])
    for fix in (current_fix, next_fix):
        if fix and fix not in fixes:
            fixes.append(fix)
    all_findings_have_fix = (
        target["smallest_safe_fix_count"] == target["finding_count"]
    )
    target["smallest_safe_fix"] = (
        fixes[0] if len(fixes) == 1 and all_findings_have_fix else None
    )
    if all_findings_have_fix:
        target["smallest_safe_fix_status"] = "evidence-based"
        target["smallest_safe_fix_unavailable_reason"] = None
    elif target["smallest_safe_fix_count"]:
        target["smallest_safe_fix_status"] = "partially-available"
        target["smallest_safe_fix_unavailable_reason"] = (
            "A verified minimum change is available for only some grouped findings."
        )
    else:
        target["smallest_safe_fix_status"] = "not-available"
    if target.get("effort") != incoming.get("effort"):
        target["effort"] = None
        target["effort_status"] = "not-estimated"
        target["effort_unavailable_reason"] = "Grouped findings do not share one supported effort estimate."
    current_impact = target.get("impact") or {}
    incoming_impact = incoming.get("impact") or {}
    current_impact["risk_score"] = max(
        current_impact.get("risk_score", 0),
        incoming_impact.get("risk_score", 0),
    )
    impact_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    current_business = current_impact.get("business_impact")
    incoming_business = incoming_impact.get("business_impact")
    if impact_rank.get(str(incoming_business).lower(), -1) > impact_rank.get(
        str(current_business).lower(), -1
    ):
        current_impact["business_impact"] = incoming_business
    target["severity"] = max(
        (target["severity"], incoming["severity"]),
        key=severity_rank,
    )
    current_impact["severity"] = target["severity"]
    target["impact"] = current_impact


def _recommendation_key(item: dict[str, Any]) -> tuple[str, str, str]:
    return (
        item["rule_id"],
        item.get("action") or "",
        item.get("guidance_unavailable_reason") or "",
    )


def build_recommendations(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group all findings into deterministic, prioritized, explainable guidance."""
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        item = _recommendation(finding)
        key = _recommendation_key(item)
        if key not in grouped:
            item["smallest_safe_fixes"] = (
                [item["smallest_safe_fix"]] if item.get("smallest_safe_fix") else []
            )
            item["guidance_links"] = item.get("guidance_links") or []
            grouped[key] = item
        else:
            _merge_recommendation(grouped[key], item)
    return sorted(
        grouped.values(),
        key=lambda item: (
            -item["priority_score"],
            -severity_rank(item["severity"]),
            -item["finding_count"],
            item["rule_id"],
            item.get("action") or "",
        ),
    )
