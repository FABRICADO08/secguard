from __future__ import annotations

from typing import Any

from backend.knowledge.advisories import (
    advisories_for,
    end_of_life_for,
)
from backend.rules.base import (
    CONFIGURATION,
    Finding,
    Rule,
    ScanContext,
)

# The worst advisory severity decides the finding severity, so one
# critical issue is not diluted by several minor ones.
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

def libraries(context: ScanContext) -> list[dict[str, Any]]:
    return [
        entry
        for entry in (context.attack_surface.get("libraries") or [])
        if isinstance(entry, dict) and entry.get("version")
    ]


def _worst(severities: list[str]) -> str:
    ranked = sorted(
        severities,
        key=lambda value: SEVERITY_ORDER.index(value)
        if value in SEVERITY_ORDER
        else 0,
    )

    return ranked[-1] if ranked else "medium"


class VulnerableComponent(Rule):
    id = "GEN-DEP-001"
    title = "Component version has known vulnerabilities"
    severity = "high"
    confidence = "firm"
    category = CONFIGURATION
    cwe = "CWE-1395"
    owasp = "A06:2021 Vulnerable and Outdated Components"
    description = (
        "The target discloses a component version that public advisories "
        "list as vulnerable. Whether the vulnerable code path is reachable "
        "depends on how the component is used, but the version itself is "
        "already known-bad."
    )
    recommendation = (
        "Upgrade the component to a release at or above the fixed version "
        "named in the advisory, then re-scan to confirm the banner and "
        "bundled filename changed."
    )
    references = (
        "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
    )

    def evaluate(self, context: ScanContext) -> list[Finding]:
        findings = []

        for entry in libraries(context):
            name = str(entry["name"])
            version = str(entry["version"])

            matches = advisories_for(name, version)

            if not matches:
                continue

            findings.append(
                self.finding(
                    context,
                    title=f"{name} {version} has known vulnerabilities",
                    severity=_worst([item.severity for item in matches]),
                    location=str(entry.get("evidence") or ""),
                    evidence={
                        "component": name,
                        "version": version,
                        "source": entry.get("source", ""),
                        "advisories": [
                            {
                                "id": item.identifier,
                                "severity": item.severity,
                                "summary": item.summary,
                                "introduced_in": item.introduced_in,
                                "fixed_in": item.fixed_in,
                                "source": item.source,
                                "source_url": item.url,
                                "last_reviewed": item.last_reviewed,
                            }
                            for item in matches
                        ],
                    },
                )
            )

        return findings


class UnsupportedComponent(Rule):
    id = "GEN-DEP-002"
    title = "Component is end-of-life or in maintenance mode"
    severity = "medium"
    confidence = "firm"
    category = CONFIGURATION
    cwe = "CWE-1104"
    owasp = "A06:2021 Vulnerable and Outdated Components"
    description = (
        "The detected component release line is no longer supported or is "
        "in maintenance mode with a reduced commitment to future fixes."
    )
    recommendation = (
        "Prefer an actively supported release line or plan a migration to "
        "an actively maintained alternative."
    )

    def evaluate(self, context: ScanContext) -> list[Finding]:
        findings = []
        for entry in libraries(context):
            name = str(entry["name"])
            version = str(entry["version"])
            support = end_of_life_for(name, version)
            if support is None:
                continue
            maintenance = support.status == "maintenance"
            status_label = "in maintenance mode" if maintenance else "end-of-life"
            findings.append(
                self.finding(
                    context,
                    title=f"{name} {version} is {status_label}",
                    severity="low" if maintenance else self.severity,
                    location=str(entry.get("evidence") or ""),
                    evidence={
                        "component": name,
                        "version": version,
                        "support_status": support.status,
                        "source": entry.get("source", ""),
                        "note": support.note,
                        "unsupported_below": support.unsupported_below,
                        "source_name": support.source,
                        "source_url": support.source_url,
                        "last_reviewed": support.last_reviewed,
                    },
                )
            )
        return findings

def rules() -> list[Rule]:
    return [
        VulnerableComponent(),
        UnsupportedComponent(),
    ]
