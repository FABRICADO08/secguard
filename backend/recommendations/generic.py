"""Rule-backed remediation guidance and evidence-based fix suggestions."""

from __future__ import annotations

import re
from typing import Any


_ALLOWED_EFFORTS = {"low", "medium", "high"}
_ALLOWED_IMPACTS = {"low", "medium", "high", "critical"}
_GENERIC_ACTION_PREFIXES = (
    "review the finding evidence",
    "apply the least-privilege remediation",
    "review and remediate",
    "fix this issue",
    "address this finding",
    "remediate appropriately",
    "follow security best practices",
    "review the evidence and",
)
_PLACEHOLDER_ACTIONS = {"", "-", "n/a", "na", "todo", "tbd", "unknown"}


def clean_action(value: Any) -> str:
    """Return reviewed, non-placeholder action text or an empty string."""
    if not isinstance(value, str):
        return ""
    text = re.sub(r"\s+", " ", value).strip()
    lowered = text.casefold()
    if lowered in _PLACEHOLDER_ACTIONS:
        return ""
    if any(lowered.startswith(prefix) for prefix in _GENERIC_ACTION_PREFIXES):
        return ""
    if len(text) < 8 or "todo" in lowered:
        return ""
    return text


def _effort_estimate(evidence: dict[str, Any]) -> dict[str, str] | None:
    value = str(evidence.get("estimated_effort") or "").strip().lower()
    if value not in _ALLOWED_EFFORTS:
        return None
    return {
        "level": value,
        "basis": str(evidence.get("effort_basis") or "rule evidence"),
    }


def _business_impact(evidence: dict[str, Any]) -> str | None:
    value = str(evidence.get("business_impact") or "").strip().lower()
    return value if value in _ALLOWED_IMPACTS else None


def _smallest_safe_fix(finding: dict[str, Any]) -> dict[str, str] | None:
    if finding.get("rule_id") != "REPO-DEP-001":
        return None
    raw_evidence = finding.get("evidence")
    evidence = raw_evidence if isinstance(raw_evidence, dict) else {}
    package = str(evidence.get("package") or "").strip()
    target = str(evidence.get("upgrade_to") or "").strip()
    if not package or not target or evidence.get("breaking_upgrade") is not False:
        return None
    return {
        "action": (
            f"Upgrade {package} to {target}, update the lockfile, "
            "and run the project's test suite."
        ),
        "package": package,
        "version": target,
        "basis": "scanner-resolved compatible upgrade that clears known advisories",
    }


def guidance_payload(finding: dict[str, Any], source: str) -> dict[str, Any]:
    """Build a compatible guidance payload without inventing missing fixes."""
    raw_evidence = finding.get("evidence")
    evidence = raw_evidence if isinstance(raw_evidence, dict) else {}
    rule_action = clean_action(finding.get("recommendation"))
    smallest_fix = _smallest_safe_fix(finding)
    action = rule_action or str((smallest_fix or {}).get("action") or "")
    available = bool(action)
    guidance_source = (
        source if rule_action else
        "evidence-based-fix-resolver" if smallest_fix else None
    )
    reason = "" if available else (
        "No reviewed, rule-specific remediation action is available for this finding. "
        "Review the evidence and consult the owning platform or rule maintainer; "
        "SecGuard has not inferred an automatic fix."
    )
    return {
        "action": action or None,
        "guidance_status": "actionable" if available else "unavailable",
        "guidance_source": guidance_source,
        "guidance_unavailable_reason": reason or None,
        "smallest_safe_fix": smallest_fix,
        "smallest_safe_fix_status": "evidence-based" if smallest_fix else "not-available",
        "smallest_safe_fix_unavailable_reason": (
            None if smallest_fix else
            "No scanner-verified compatible upgrade target is present; no minimum fix is inferred."
            if finding.get("rule_id") == "REPO-DEP-001" else
            "This rule does not provide a validated minimum change; consult the action and verification guidance."
        ),
        "effort": _effort_estimate(evidence),
        "business_impact": _business_impact(evidence),
    }


def generic_guidance(finding: dict[str, Any]) -> dict[str, Any]:
    """Use rule-authored guidance for generic, repository and OutSystems findings."""
    return guidance_payload(finding, "rule-authored")
