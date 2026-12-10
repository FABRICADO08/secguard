from __future__ import annotations

from typing import Any

from backend.risk.confidence import CONFIRMED, FIRM, TENTATIVE
from backend.rules.base import (
    AUTHENTICATION,
    AUTHORIZATION,
    CONFIGURATION,
    INFORMATION_DISCLOSURE,
    INPUT_VALIDATION,
    TRANSPORT,
    Finding,
)
from backend.platforms.finding_utils import (
    FindingCatalogue,
    normalize_findings,
)

PLATFORM = "OutSystems"


# Metadata the analyzer does not carry: category, weakness references
# and how much the model tells us about real exploitability.
RULE_CATALOGUE: dict[str, dict[str, str]] = {
    "OSSEC-101": {
        "title": "Screen is reachable without a role",
        "severity": "high",
        "description": "A screen can be reached without an assigned role, potentially exposing functionality or data to anonymous users.",
        "recommendation": "Assign the intended application roles to the screen; keep anonymous access only where it is explicitly required and reviewed.",
        "evidence": "Module, screen name, anonymous-access setting and configured roles.",
        "category": AUTHORIZATION,
        "confidence": CONFIRMED,
        "cwe": "CWE-306",
        "owasp": "A01:2021 Broken Access Control",
    },
    "OSSEC-102": {
        "title": "Exposed API method requires no authentication",
        "severity": "critical",
        "description": "An exposed API method does not require authentication, allowing unauthenticated callers to invoke it.",
        "recommendation": "Require the appropriate authentication scheme and verify that the method exposes only the intended data and operations.",
        "evidence": "Module, REST/SOAP service, operation, protocol, HTTP verb where applicable and authentication setting.",
        "category": AUTHENTICATION,
        "confidence": CONFIRMED,
        "cwe": "CWE-306",
        "owasp": "A07:2021 Identification and Authentication Failures",
    },
    "OSSEC-103": {
        "title": "Public entity allows writes from consuming modules",
        "severity": "medium",
        "description": "A public entity permits consuming modules to write data without a sufficiently restrictive boundary.",
        "recommendation": "Remove public write access or enforce explicit module and role permissions for each write operation.",
        "evidence": "Module, entity, public flag, write capability and consuming modules.",
        "category": AUTHORIZATION,
        "confidence": FIRM,
        "cwe": "CWE-284",
        "owasp": "A01:2021 Broken Access Control",
    },
    "OSSEC-108": {
        "title": "Anonymous role can write to a public entity",
        "severity": "high",
        "description": "A public entity grants create, update or delete permissions to an anonymous or everyone role.",
        "recommendation": "Remove anonymous write permissions and require authenticated roles; route mutations through server actions that validate ownership and input.",
        "evidence": "Public entity identity, anonymous role name and explicit create/update/delete permissions.",
        "category": AUTHORIZATION,
        "confidence": CONFIRMED,
        "cwe": "CWE-862",
        "owasp": "A01:2021 Broken Access Control",
    },
    "OSSEC-109": {
        "title": "Anonymous role can read sensitive public entity attributes",
        "severity": "high",
        "description": "A public entity grants anonymous read access to attributes whose names indicate credentials or personal data.",
        "recommendation": "Remove anonymous read permission or expose a dedicated server action that returns only the minimum fields required by the public use case.",
        "evidence": "Public entity identity, anonymous read role and sensitive attribute names.",
        "category": AUTHORIZATION,
        "confidence": TENTATIVE,
        "cwe": "CWE-862",
        "owasp": "A01:2021 Broken Access Control",
    },
    "OSSEC-110": {
        "title": "Site property default resembles a credential",
        "severity": "high",
        "description": "A site property contains a provider-shaped credential in its default value, even though its property name is not sensitive.",
        "recommendation": "Rotate or revoke the credential, remove it from the default value, and inject it through the environment's secret store.",
        "evidence": "Credential pattern family and a one-way fingerprint; the default value is never returned.",
        "category": INFORMATION_DISCLOSURE,
        "confidence": TENTATIVE,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification and Authentication Failures",
    },
    "OSSEC-104": {
        "title": "Site property ships a secret as its default value",
        "severity": "high",
        "description": "A site property contains a secret in its default value, risking disclosure through exports or environment configuration.",
        "recommendation": "Remove the secret from the default value, rotate it, and inject it through the deployment secret store.",
        "evidence": "Module, property name and secret-presence evidence; secret values are never returned.",
        "category": INFORMATION_DISCLOSURE,
        "confidence": TENTATIVE,
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification and Authentication Failures",
    },
    "OSSEC-105": {
        "title": "Sensitive attribute is stored unencrypted",
        "severity": "high",
        "description": "A sensitive attribute is stored without encryption, increasing exposure if the database or backups are accessed.",
        "recommendation": "Enable the platform's supported encryption or tokenisation for sensitive values and restrict access to the attribute.",
        "evidence": "Module, entity, attribute and sensitivity/encryption flags.",
        "category": INFORMATION_DISCLOSURE,
        "confidence": TENTATIVE,
        "cwe": "CWE-311",
        "owasp": "A02:2021 Cryptographic Failures",
    },
    "OSSEC-106": {
        "title": "Advanced SQL expands a parameter inline",
        "severity": "critical",
        "description": "A SQL statement expands an input parameter inline, creating an injection risk.",
        "recommendation": "Use parameter binding for every user-controlled value and avoid concatenating input into SQL text.",
        "evidence": "Module, query/action name and the parameter interpolation evidence.",
        "category": INPUT_VALIDATION,
        "confidence": FIRM,
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
    },
    "OSSEC-107": {
        "title": "Consumed API is called over plain HTTP",
        "severity": "medium",
        "description": "A consumed API uses plain HTTP, allowing traffic to be observed or modified in transit.",
        "recommendation": "Use HTTPS with certificate validation and update the endpoint configuration.",
        "evidence": "Module, consumed API name and endpoint scheme.",
        "category": TRANSPORT,
        "confidence": CONFIRMED,
        "cwe": "CWE-319",
        "owasp": "A02:2021 Cryptographic Failures",
    },
}


DEFAULT_METADATA: dict[str, str] = {
    "title": "OutSystems model security finding",
    "category": CONFIGURATION,
    "confidence": FIRM,
    "cwe": "",
    "owasp": "A04:2021 Insecure Design",
}


def _evidence(raw: dict[str, Any]) -> dict[str, Any]:
    evidence = dict(raw.get("evidence") or {})

    module = raw.get("module")

    if module:
        evidence.setdefault("module", module)

    return evidence


CATALOGUE = FindingCatalogue(PLATFORM, RULE_CATALOGUE, DEFAULT_METADATA, "OSSEC-000")


def to_finding(raw: dict[str, Any]) -> Finding:
    """Map one analyzer result onto the normalized finding schema."""
    return CATALOGUE.finding(raw, str(raw.get("location") or ""), _evidence(raw))


def to_findings(raw_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize analyzer output, worst findings first."""
    return normalize_findings(raw_findings, to_finding)


__all__ = ["PLATFORM", "RULE_CATALOGUE", "to_finding", "to_findings"]
