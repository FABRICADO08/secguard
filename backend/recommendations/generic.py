"""Structured remediation metadata derived only from finding evidence."""

from __future__ import annotations

from typing import Any

from backend.risk.confidence import confidence_multiplier, normalize_confidence
from backend.risk.scoring import finding_score
from backend.risk.severity import normalize_severity
from backend.recommendations.verification import verification_for


def _risk_score(finding: dict[str, Any]) -> int:
    risk = finding.get("risk") or {}
    value = risk.get("score")
    if isinstance(value, (int, float)):
        return max(0, min(100, round(value)))
    return finding_score(finding.get("severity"), finding.get("confidence"))


def _explicit_exposure(finding: dict[str, Any]) -> bool:
    evidence = finding.get("evidence") or {}
    keys = ("exposure", "network_exposure", "public_access", "publicly_accessible", "internet_exposed")
    for key in keys:
        value = evidence.get(key, finding.get(key))
        if value is True or str(value or "").strip().lower() in {
            "public", "internet", "internet-facing", "external"
        }:
            return True
    return False


def _critical_asset(finding: dict[str, Any]) -> bool:
    evidence = finding.get("evidence") or {}
    value = evidence.get("asset_criticality", finding.get("asset_criticality"))
    return str(value or "").strip().lower() in {"critical", "high"}


def _known_exploitability(finding: dict[str, Any]) -> bool:
    evidence = finding.get("evidence") or {}
    value = evidence.get("exploitability", finding.get("exploitability"))
    known_exploited = evidence.get("known_exploited", finding.get("known_exploited"))
    confirmed_values = {"true", "yes", "1", "known-exploited", "actively-exploited"}
    return (
        known_exploited is True
        or str(known_exploited or "").strip().lower() in confirmed_values
        or str(value or "").strip().lower()
        in {"high", "confirmed", "known-exploited", "actively-exploited"}
    )


def _priority(score: int) -> str:
    if score >= 85:
        return "P1"
    if score >= 65:
        return "P2"
    if score >= 40:
        return "P3"
    return "P4"


def _guidance_basis(finding: dict[str, Any]) -> str:
    confidence = normalize_confidence(finding.get("confidence"))
    if confidence == "tentative":
        return "heuristic"
    if finding.get("evidence"):
        return "rule-based-evidence"
    return "unverified"


def _empty_effort() -> dict[str, str]:
    return {
        "level": "not-estimated",
        "reason": "No reviewed effort estimate is registered for this rule.",
    }


def _smallest_safe_fix() -> dict[str, str]:
    return {
        "status": "not-provided",
        "reason": "No evidence-backed, rule-specific minimal patch is registered.",
    }


def build_guidance(finding: dict[str, Any]) -> dict[str, Any]:
    """Create structured guidance for one finding without inventing a fix."""
    action = str(finding.get("recommendation") or "").strip()
    return {
        "action": action or None,
        "rationale": str(finding.get("description") or finding.get("title") or "").strip(),
        "guidance_status": "available" if action else "unavailable",
        "action_source": "finding.recommendation" if action else "none",
        "guidance_reason": "" if action else (
            "No rule-specific remediation action is registered. Review the evidence manually; "
            "do not infer a fix from the finding title alone."
        ),
        "guidance_basis": _guidance_basis(finding),
        "verification": verification_for(finding),
        "impact": {
            "level": normalize_severity(finding.get("severity")),
            "basis": "normalized finding severity",
        },
        "effort": _empty_effort(),
        "smallest_safe_fix": _smallest_safe_fix(),
        "references": list(dict.fromkeys(
            str(item) for item in (finding.get("references") or []) if str(item).strip()
        )),
        "priority_inputs": {
            "risk_score": _risk_score(finding),
            "severity": normalize_severity(finding.get("severity")),
            "confidence": normalize_confidence(finding.get("confidence")),
            "public_exposure": _explicit_exposure(finding),
            "critical_asset": _critical_asset(finding),
        },
    }


def aggregate_priority(
    findings: list[dict[str, Any]],
    unique_locations: int,
) -> tuple[str, int, dict[str, Any]]:
    """Prioritize deterministically using existing risk and explicit scope signals."""
    risk_score = max((_risk_score(item) for item in findings), default=0)
    scope_bonus = min(10, max(0, unique_locations - 1) * 2)
    exposure = any(_explicit_exposure(item) for item in findings)
    critical_asset = any(_critical_asset(item) for item in findings)
    exploited = any(_known_exploitability(item) for item in findings)
    remediation_available = any(str(item.get("recommendation") or "").strip() for item in findings)
    confidence = max(
        (normalize_confidence(item.get("confidence")) for item in findings),
        key=confidence_multiplier,
        default="firm",
    )
    exposure_bonus = 10 if exposure else 0
    criticality_bonus = 10 if critical_asset else 0
    exploitability_bonus = 10 if exploited else 0
    score = min(
        100, risk_score + scope_bonus + exposure_bonus + criticality_bonus + exploitability_bonus
    )
    factors = {
        "base_risk_score": risk_score,
        "confidence": confidence,
        "unique_locations": unique_locations,
        "scope_bonus": scope_bonus,
        "public_exposure": exposure,
        "exposure_bonus": exposure_bonus,
        "critical_asset": critical_asset,
        "criticality_bonus": criticality_bonus,
        "known_exploitability": exploited,
        "exploitability_bonus": exploitability_bonus,
        "remediation_available": remediation_available,
    }
    return _priority(score), score, factors

_GENERIC_PLACEHOLDERS = {
    "fix the issue",
    "improve security",
    "follow best practices",
    "review and remediate",
    "ensure security",
    "address the finding",
}

_CONTRADICTORY_GUIDANCE = {
    "REPO-SEC-007": ("disable certificate validation", "turn off certificate verification"),
    "REPO-IAC-018": ("use tls 1.0", "use tls 1.1", "allow tls 1.0", "allow tls 1.1"),
    "REPO-IAC-012": ("grant write-all", "use write-all permissions"),
}


def validate_guidance_text(finding: dict[str, Any]) -> list[str]:
    """Return actionable quality errors without guessing a replacement fix."""
    action = str(finding.get("recommendation") or "").strip()
    if not action:
        return ["missing-action"]
    normalized = " ".join(action.lower().split())
    errors = []
    plain_action = normalized.rstrip(".! ")
    if (
        len(normalized) < 12
        or any(plain_action.startswith(phrase) for phrase in _GENERIC_PLACEHOLDERS)
    ):
        errors.append("generic-or-insufficient-action")
    title = str(finding.get("title") or "").strip().lower()
    description = str(finding.get("description") or "").strip().lower()
    if normalized in {title, description}:
        errors.append("action-repeats-finding")
    if any(token in normalized for token in ("todo", "tbd", "fixme", "insert recommendation")):
        errors.append("placeholder-action")
    if any(token in normalized for token in _CONTRADICTORY_GUIDANCE.get(str(finding.get("rule_id") or ""), ())):
        errors.append("contradictory-action")
    return errors
