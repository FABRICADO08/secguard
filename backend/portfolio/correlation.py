"""Conservative cross-target finding correlation; never deduplicates stored evidence."""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any

_TOKEN = re.compile(r"[^a-z0-9.+_-]+")


def _normal(value: Any) -> str:
    return _TOKEN.sub("", str(value or "").strip().lower())


def _first_value(objects: list[dict[str, Any]], keys: tuple[str, ...]) -> str:
    for source in objects:
        for key in keys:
            value = _normal(source.get(key))
            if value:
                return value
    return ""


def _correlation_identity(finding: dict[str, Any]) -> tuple[str, str, str] | None:
    evidence = finding.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    metadata = finding.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    sources = [finding, evidence, metadata]
    advisory = _first_value(
        sources,
        ("cve", "cve_id", "ghsa_id", "advisory_id", "vulnerability_id"),
    )
    ecosystem = _first_value(sources, ("ecosystem", "package_ecosystem"))
    package = _first_value(
        sources,
        ("package_name", "package", "component", "dependency_name"),
    )
    if not advisory or not ecosystem or not package:
        return None
    return advisory, ecosystem, package


def _candidate_id(identity: tuple[str, str, str]) -> str:
    digest = hashlib.sha256("|".join(identity).encode()).hexdigest()
    return f"correlation-{digest[:20]}"


def _member(
    target: dict[str, Any],
    application_id: str,
    finding: dict[str, Any],
) -> dict[str, Any]:
    return {
        "target_id": str(target.get("id") or ""),
        "target_type": str(target.get("type") or ""),
        "target_label": str(target.get("label") or ""),
        "application_id": application_id,
        "finding_id": str(finding.get("id") or ""),
        "rule_id": str(finding.get("rule_id") or ""),
        "severity": str(finding.get("severity") or "informational"),
        "title": str(finding.get("title") or "Finding")[:300],
        "location": str(finding.get("location") or "")[:300],
        "platform": str(finding.get("platform") or ""),
    }


def correlate_target_findings(
    target_records: list[tuple[dict[str, Any], str, list[dict[str, Any]]]],
) -> list[dict[str, Any]]:
    """Return candidate groups with the exact evidence needed to audit a match.

    A group requires an identical normalized advisory identifier, ecosystem and
    package name from at least two distinct targets. Findings are not merged,
    suppressed, re-keyed or assigned a new severity.
    """
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for target, application_id, findings in target_records:
        for finding in findings:
            identity = _correlation_identity(finding)
            if identity is None:
                continue
            groups[identity].append(_member(target, application_id, finding))

    candidates = []
    for identity, members in sorted(groups.items()):
        distinct_targets = {item["target_id"] for item in members}
        if len(distinct_targets) < 2:
            continue
        candidates.append({
            "id": _candidate_id(identity),
            "kind": "same_advisory_same_component",
            "status": "candidate_not_deduplicated",
            "confidence": "high",
            "advisory_id": identity[0].upper(),
            "ecosystem": identity[1],
            "package": identity[2],
            "target_count": len(distinct_targets),
            "finding_count": len(members),
            "members": sorted(
                members,
                key=lambda item: (
                    item["target_id"], item["application_id"], item["finding_id"]
                ),
            ),
            "policy": (
                "Related evidence only. Each finding remains stored and independently "
                "actionable; no duplicate is suppressed and no severity is combined."
            ),
        })
    return candidates
