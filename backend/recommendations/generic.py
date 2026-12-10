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
    "no recommendation is available",
    "no remediation is available",
    "no safe fix is available",
    "manual review required",
    "review manually",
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


def _upgrade_evidence(finding: dict[str, Any]) -> tuple[str, str, Any]:
    raw = finding.get("evidence")
    evidence = raw if isinstance(raw, dict) else {}
    return (
        str(evidence.get("package") or "").strip(),
        str(evidence.get("upgrade_to") or "").strip(),
        evidence.get("breaking_upgrade"),
    )


def _action_conflicts_with_upgrade(finding: dict[str, Any], target: str) -> bool:
    action = clean_action(finding.get("recommendation")).casefold()
    blocked = ("do not upgrade", "avoid upgrading", "hold the current version")
    if any(phrase in action for phrase in blocked):
        return True
    versions = re.findall(r"(?<![\w])\d+\.\d+(?:\.\d+)?(?![\w])", action)
    return bool(versions and target.casefold() not in action)


def _rule_action_conflicts_with_resolver(finding: dict[str, Any]) -> bool:
    if finding.get("rule_id") != "REPO-DEP-001":
        return False
    _, target, breaking = _upgrade_evidence(finding)
    return bool(target and breaking is False and _action_conflicts_with_upgrade(finding, target))


def _smallest_safe_fix(finding: dict[str, Any]) -> dict[str, str] | None:
    if finding.get("rule_id") != "REPO-DEP-001":
        return None
    package, target, breaking = _upgrade_evidence(finding)
    if not package or not target or breaking is not False:
        return None
    if _action_conflicts_with_upgrade(finding, target):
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


def _dependency_fix_unavailable_reason(finding: dict[str, Any]) -> str:
    _, target, breaking = _upgrade_evidence(finding)
    if breaking is True:
        return "The resolver marks the available upgrade as breaking; no automatic minimum fix is offered."
    if target and _action_conflicts_with_upgrade(finding, target):
        return "The rule action and resolver target specify different versions; no safe fix is shown until reconciled."
    return "No scanner-verified compatible upgrade target is present; no minimum fix is inferred."


def _smallest_fix_reason(
    finding: dict[str, Any], smallest_fix: dict[str, str] | None
) -> str | None:
    if smallest_fix:
        return None
    if finding.get("rule_id") == "REPO-DEP-001":
        return _dependency_fix_unavailable_reason(finding)
    return "This rule does not provide a validated minimum change; consult the action and verification guidance."


def _action_details(
    finding: dict[str, Any], source: str, smallest_fix: dict[str, str] | None
) -> tuple[str, str | None]:
    rule_action = clean_action(finding.get("recommendation"))
    if rule_action and _rule_action_conflicts_with_resolver(finding):
        return "", None
    if rule_action:
        return rule_action, source
    if smallest_fix:
        return smallest_fix["action"], "evidence-based-fix-resolver"
    return "", None


def _guidance_status(finding: dict[str, Any], action: str) -> tuple[str, str | None]:
    if action:
        return "actionable", None
    if _rule_action_conflicts_with_resolver(finding):
        return (
            "unavailable",
            "The rule-authored action and dependency resolver target specify different versions. "
            "No action is presented until the rule guidance is reconciled.",
        )
    return (
        "unavailable",
        "No reviewed, rule-specific remediation action is available for this finding. "
        "Review the evidence and consult the owning platform or rule maintainer; "
        "SecGuard has not inferred an automatic fix.",
    )


def guidance_payload(finding: dict[str, Any], source: str) -> dict[str, Any]:
    """Build a compatible guidance payload without inventing missing fixes."""
    raw_evidence = finding.get("evidence")
    evidence = raw_evidence if isinstance(raw_evidence, dict) else {}
    smallest_fix = _smallest_safe_fix(finding)
    action, guidance_source = _action_details(finding, source, smallest_fix)
    status, unavailable_reason = _guidance_status(finding, action)
    return {
        "action": action or None,
        "guidance_status": status,
        "guidance_source": guidance_source,
        "guidance_unavailable_reason": unavailable_reason,
        "smallest_safe_fix": smallest_fix,
        "smallest_safe_fix_status": "evidence-based" if smallest_fix else "not-available",
        "smallest_safe_fix_unavailable_reason": _smallest_fix_reason(finding, smallest_fix),
        "effort": _effort_estimate(evidence),
        "business_impact": _business_impact(evidence),
    }


def generic_guidance(finding: dict[str, Any]) -> dict[str, Any]:
    """Use rule-authored guidance for generic, repository and OutSystems findings."""
    return guidance_payload(finding, "rule-authored")
