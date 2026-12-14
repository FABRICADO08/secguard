"""Mendix-specific remediation guidance."""

from __future__ import annotations

from typing import Any

from backend.recommendations.generic import guidance_payload


def mendix_guidance(finding: dict[str, Any]) -> dict[str, Any]:
    """Preserve model-rule actions without inventing a model mutation."""
    return guidance_payload(finding, "mendix-rule-catalogue")
