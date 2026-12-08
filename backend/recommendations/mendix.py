"""Mendix-specific guidance boundaries for model-export findings."""

from __future__ import annotations

from typing import Any

from backend.recommendations.generic import build_guidance


def mendix_guidance(finding: dict[str, Any]) -> dict[str, Any]:
    """Add the model-export boundary to otherwise normalized guidance."""
    guidance = build_guidance(finding)
    guidance["evidence_scope"] = "Mendix model export"
    guidance["limitations"] = [
        "A model export does not prove runtime authorization behaviour; verify with role-specific tests."
    ]
    if str(finding.get("rule_id") or "") == "MXSEC-203":
        guidance["limitations"].append(
            "The Java action implementation is not present in the model export and requires separate source review."
        )
    return guidance
