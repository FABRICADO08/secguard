from __future__ import annotations

from typing import Any

from backend.risk.confidence import CONFIRMED, FIRM
from backend.rules.base import (
    AUTHORIZATION,
    CONFIGURATION,
    INFORMATION_DISCLOSURE,
    Finding,
)
from backend.platforms.finding_utils import (
    FindingCatalogue,
    normalize_findings,
)

PLATFORM = "Mendix"


# Metadata the analyzer does not carry: category, weakness references
# and how much the model tells us about real exploitability.
RULE_CATALOGUE: dict[str, dict[str, str]] = {
    "MXSEC-101": {
        "title": "Entity access rule grants broad write access",
        "severity": "high",
        "description": "Entity access rules grant roles broad create, update or delete permissions, potentially exposing business data to unauthorized changes.",
        "recommendation": "Restrict create, update and delete permissions to the smallest set of roles required; validate XPath constraints and test each role.",
        "evidence": "Module, entity, affected roles, XPath constraint and CRUD access flags.",
        "category": AUTHORIZATION,
        "confidence": CONFIRMED,
        "cwe": "CWE-284",
        "owasp": "A01:2021 Broken Access Control",
    },
    "MXSEC-102": {
        "title": "Sensitive entity has no explicit access rules",
        "severity": "high",
        "description": "A sensitive entity has no explicit entity access rules, so access may be broader than the application intends.",
        "recommendation": "Define explicit entity access rules for each application role and deny access by default.",
        "evidence": "Entity, module, sensitive-data classification and absence of explicit access rules.",
        "category": AUTHORIZATION,
        "confidence": CONFIRMED,
        "cwe": "CWE-1220",
        "owasp": "A01:2021 Broken Access Control",
    },
    "MXSEC-106": {
        "title": "Sensitive attribute is accessible to application roles",
        "severity": "high",
        "description": "One or more sensitive attributes are accessible to roles that may not need the data.",
        "recommendation": "Restrict sensitive attributes to approved roles and avoid exposing credentials or personal data to general application roles.",
        "evidence": "Entity, attribute names, sensitive categories and roles with access.",
        "category": INFORMATION_DISCLOSURE,
        "confidence": FIRM,
        "cwe": "CWE-200",
        "owasp": "A01:2021 Broken Access Control",
    },
    "MXSEC-201": {
        "title": "Microflow bypasses entity access without a role restriction",
        "severity": "high",
        "description": "A server microflow disables entity access and has no module-role allow-list. Operations in the flow may therefore bypass entity-level authorization unless equivalent checks are enforced explicitly.",
        "recommendation": "Enable entity access where possible. Otherwise restrict the flow to least-privilege module roles and enforce authorization and object-level checks within the flow.",
        "evidence": "Microflow identity, apply-entity-access setting and allowed module roles.",
        "category": AUTHORIZATION,
        "confidence": FIRM,
        "cwe": "CWE-862",
        "owasp": "A01:2021 Broken Access Control",
    },
    "MXSEC-202": {
        "title": "Role-restricted microflow bypasses entity access for data mutation",
        "severity": "high",
        "description": "A microflow is restricted to module roles but disables entity access and contains create, change, delete or commit activities. The role allow-list does not prove that object-level authorization is enforced for the affected records.",
        "recommendation": "Enable entity access where possible. Otherwise enforce and test object-level authorization before each mutating operation; review Java actions separately because their source is not available in the model export.",
        "evidence": "Microflow identity, allowed module roles, apply-entity-access setting, and identified mutating activity IDs/types.",
        "category": AUTHORIZATION,
        "confidence": FIRM,
        "cwe": "CWE-862",
        "owasp": "A01:2021 Broken Access Control",
    },
    "MXSEC-203": {
        "title": "Java action is called from a microflow that bypasses entity access",
        "severity": "medium",
        "description": "A role-restricted microflow disables entity access and invokes a Java action. The dump-mpr model identifies the call site but does not include the Java implementation, so direct database access and authorization checks cannot be verified.",
        "recommendation": "Review the referenced Java action source for direct database access, authorization checks and object-level ownership validation; enable entity access where possible.",
        "evidence": "Microflow identity, allowed module roles, Java action qualified names and activity IDs.",
        "category": AUTHORIZATION,
        "confidence": FIRM,
        "cwe": "CWE-862",
        "owasp": "A01:2021 Broken Access Control",
    },
    "MXSEC-401": {
        "title": "Association has cascading delete behaviour",
        "severity": "medium",
        "description": "Deleting one object may automatically delete associated objects and cause unintended data loss.",
        "recommendation": "Review the association's delete behaviour; use restrict or an explicit soft-delete workflow where related records must be retained.",
        "evidence": "Association, source and target entities, and configured delete behaviour.",
        "category": CONFIGURATION,
        "confidence": FIRM,
        "cwe": "CWE-284",
        "owasp": "A04:2021 Insecure Design",
    },
}


DEFAULT_METADATA: dict[str, str] = {
    "title": "Mendix model security finding",
    "category": CONFIGURATION,
    "confidence": FIRM,
    "cwe": "",
    "owasp": "A04:2021 Insecure Design",
}


def _location(raw: dict[str, Any]) -> str:
    return str(
        raw.get("entity")
        or raw.get("microflow")
        or raw.get("page")
        or raw.get("association")
        or raw.get("module")
        or ""
    )


def _evidence(raw: dict[str, Any]) -> dict[str, Any]:
    evidence = dict(raw.get("evidence") or {})

    for key in (
        "module",
        "microflow",
        "page",
        "roles",
        "access",
        "xpath",
        "attributes",
        "sensitive",
        "sensitive_categories",
    ):
        value = raw.get(key)

        if value not in (None, "", [], {}):
            evidence.setdefault(key, value)

    return evidence


CATALOGUE = FindingCatalogue(PLATFORM, RULE_CATALOGUE, DEFAULT_METADATA, "MXSEC-000")


def to_finding(raw: dict[str, Any]) -> Finding:
    """Map one analyzer result onto the normalized finding schema."""
    return CATALOGUE.finding(raw, _location(raw), _evidence(raw))


def to_findings(raw_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize analyzer output, worst findings first."""
    return normalize_findings(raw_findings, to_finding)


__all__ = ["PLATFORM", "RULE_CATALOGUE", "to_finding", "to_findings"]
