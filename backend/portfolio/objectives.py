"""
Portfolio objectives and the pull-request gate.

Objectives are targets every application should meet ("no critical
findings", "at least 3.5 maintainability stars"). The gate compares a
pull request's scan with its base branch and fails only when the change
makes things worse, so existing debt never blocks unrelated work.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}

MAX_CRITICAL = "max_critical"
MAX_HIGH = "max_high"
MIN_MAINTAINABILITY = "min_maintainability"
MIN_HEALTH = "min_health"

# Objective id -> (label, kind, lowest allowed value, highest allowed value).
CATALOGUE: dict[str, tuple[str, str, float, float]] = {
    MAX_CRITICAL: ("Critical findings at most", "count", 0, 10000),
    MAX_HIGH: ("High findings at most", "count", 0, 10000),
    MIN_MAINTAINABILITY: ("Maintainability at least (stars)", "stars", 0.5, 5.5),
    MIN_HEALTH: ("Health score at least", "score", 0, 100),
}

DEFAULTS: dict[str, float | None] = {
    MAX_CRITICAL: 0,
    MAX_HIGH: None,
    MIN_MAINTAINABILITY: None,
    MIN_HEALTH: None,
}

_MAXIMUMS = frozenset({MAX_CRITICAL, MAX_HIGH})


def _number(name: str, value: object) -> tuple[float | None, str]:
    label, kind, low, high = CATALOGUE[name]
    if value is None or value == "":
        return None, ""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None, f"{label} must be a number."
    try:
        number = float(value)
    except ValueError:
        return None, f"{label} must be a number."
    if not low <= number <= high:
        return None, f"{label} must be between {low:g} and {high:g}."
    if kind == "stars":
        return round(number, 1), ""
    if number != int(number):
        return None, f"{label} must be a whole number."
    return int(number), ""


def clean(payload: object) -> tuple[dict[str, float | None], str]:
    """Validate an objectives update; an empty value switches an objective off."""
    if not isinstance(payload, dict):
        return {}, "Send the objectives as a JSON object."
    unknown = sorted(set(payload) - set(CATALOGUE))
    if unknown:
        return {}, f"Unknown objective: {unknown[0]}."
    objectives: dict[str, float | None] = {}
    for name in CATALOGUE:
        value, problem = _number(name, payload.get(name))
        if problem:
            return {}, problem
        objectives[name] = value
    return objectives, ""


def report_summary(report: dict[str, Any]) -> dict[str, Any]:
    """The fields of a scanner report that objectives are measured on."""
    return {
        "severity_counts": (report.get("summary") or {}).get("severity_counts") or {},
        "maintainability": (report.get("maintainability") or {}).get("rating"),
        "health": report.get("health") or {},
    }


def _actual(name: str, scan: dict[str, Any]) -> float | None:
    counts = scan.get("severity_counts") or {}
    if name == MAX_CRITICAL:
        return counts.get("critical", 0)
    if name == MAX_HIGH:
        return counts.get("high", 0)
    if name == MIN_MAINTAINABILITY:
        return scan.get("maintainability")
    return ((scan.get("health") or {}).get("overall") or {}).get("score")


def evaluate(objectives: dict[str, Any], scan: dict[str, Any]) -> dict[str, Any]:
    """
    Check one scan summary against the objectives.

    ``met`` is ``None`` when no objective could be measured (for example a
    maintainability target on a scan without a rating).
    """
    results = []
    for name, target in objectives.items():
        if target is None or name not in CATALOGUE:
            continue
        actual = _actual(name, scan)
        met = None if actual is None else actual <= target if name in _MAXIMUMS else actual >= target
        results.append({"id": name, "label": CATALOGUE[name][0], "target": target, "actual": actual, "met": met})
    measured = [result["met"] for result in results if result["met"] is not None]
    return {"met": all(measured) if measured else None, "results": results}


_FINGERPRINT_EVIDENCE = ("snippet", "package", "advisory", "element")


def _identity(finding: dict[str, Any]) -> tuple[str, ...]:
    """Rule, file, title and the evidence naming the occurrence, without line numbers, which move."""
    location = str(finding.get("location") or "")
    path, _, line = location.rpartition(":")
    if not (path and line.isdigit()):
        path = location
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    marks = tuple(" ".join(str(evidence.get(key) or "").split()) for key in _FINGERPRINT_EVIDENCE)
    return (str(finding.get("rule_id") or ""), path, str(finding.get("title") or ""), *marks)


def _gated(findings: list[dict[str, Any]], threshold: int, skip_mendix: bool) -> list[dict[str, Any]]:
    return [
        finding
        for finding in findings
        if SEVERITY_RANK.get(str(finding.get("severity") or ""), 0) >= threshold
        and not (skip_mendix and str(finding.get("rule_id") or "").startswith("MXSEC-"))
    ]


def new_findings(
    head: dict[str, Any],
    base: dict[str, Any],
    severity: str = "high",
) -> list[dict[str, Any]]:
    """Findings at or above ``severity`` the pull request adds to its base branch."""
    threshold = SEVERITY_RANK[severity]
    # Model findings are only comparable when the base scan analysed every Mendix project.
    skip_mendix = not (base.get("mendix") or {}).get("analyzed")
    remaining = Counter(_identity(finding) for finding in _gated(base.get("findings") or [], threshold, skip_mendix))
    added = []
    for finding in _gated(head.get("findings") or [], threshold, skip_mendix):
        key = _identity(finding)
        if remaining[key]:
            remaining[key] -= 1
        else:
            added.append(finding)
    return added


def _license_violation_keys(report: dict[str, Any]) -> set[tuple[str, str, str, str]]:
    dependencies = report.get("dependencies")
    if not isinstance(dependencies, list):
        return set()
    return {
        (
            str(item.get("ecosystem") or ""),
            str(item.get("name") or ""),
            str(item.get("version") or ""),
            str(item.get("manifest") or ""),
        )
        for item in dependencies
        if isinstance(item, dict)
        and isinstance(item.get("license_policy"), dict)
        and item["license_policy"].get("status") == "violation"
    }


def _license_policy_delta(head: dict[str, Any], base: dict[str, Any]) -> tuple[int, int]:
    head_policy = head.get("license_policy") if isinstance(head.get("license_policy"), dict) else {}
    base_policy = base.get("license_policy") if isinstance(base.get("license_policy"), dict) else {}
    head_keys = _license_violation_keys(head)
    base_keys = _license_violation_keys(base)
    current = int(head_policy.get("violations") or 0)
    new = len(head_keys - base_keys) if head_keys or base_keys else max(
        0, current - int(base_policy.get("violations") or 0)
    )
    return current, new


def _finding_gate_problems(findings: list[dict[str, Any]], severity: str) -> list[str]:
    if not findings:
        return []
    return [f"{len(findings)} new finding(s) at or above {severity} severity."]


def _maintainability_gate_problem(before: float | None, after: float | None, max_drop: float) -> list[str]:
    if before is None or after is None or after >= before - max_drop:
        return []
    return [f"Maintainability drops from {before:.1f} to {after:.1f} stars."]


def _objective_gate_problems(objectives, head_summary, base_summary) -> list[str]:
    previous = {
        result["id"]: result["met"]
        for result in evaluate(objectives, base_summary)["results"]
    }
    missed = [
        result for result in evaluate(objectives, head_summary)["results"]
        if result["met"] is False and previous.get(result["id"]) is not False
    ]
    return [
        f"Objective missed: {result['label']} {result['target']:g} (now {result['actual']:g})."
        for result in missed
    ]


def _finding_classification(
    head: dict[str, Any], base: dict[str, Any], severity: str
) -> dict[str, int]:
    if severity == "none":
        head_items: list[dict[str, Any]] = []
        base_items: list[dict[str, Any]] = []
    else:
        threshold = SEVERITY_RANK[severity]
        skip_mendix = not (base.get("mendix") or {}).get("analyzed")
        head_items = _gated(head.get("findings") or [], threshold, skip_mendix)
        base_items = _gated(base.get("findings") or [], threshold, skip_mendix)
    remaining = Counter(_identity(item) for item in base_items)
    new_count = existing_count = 0
    for item in head_items:
        key = _identity(item)
        if remaining[key]:
            remaining[key] -= 1
            existing_count += 1
        else:
            new_count += 1
    resolved_count = sum(remaining.values())
    supply_chain = head.get("supply_chain") if isinstance(head.get("supply_chain"), dict) else {}
    suppressed = supply_chain.get("suppressed_findings") or []
    accepted_risk = sum(
        str((item.get("triage") or {}).get("status") or item.get("status") or "") == "accepted_risk"
        for item in head_items if isinstance(item, dict)
    )
    return {
        "new": new_count,
        "existing": existing_count,
        "resolved": resolved_count,
        "suppressed": len(suppressed) if isinstance(suppressed, list) else 0,
        "accepted_risk": accepted_risk,
    }


def gate(
    head: dict[str, Any],
    base: dict[str, Any],
    objectives: dict[str, Any],
    severity: str = "high",
    max_rating_drop: float = 0.2,
    fail_on_license_violations: bool = False,
) -> dict[str, Any]:
    """Fail on new findings, maintainability regressions, objective misses or enabled licence violations."""
    added = new_findings(head, base, severity) if severity != "none" else []
    head_summary, base_summary = report_summary(head), report_summary(base)
    before = base_summary["maintainability"]
    after = head_summary["maintainability"]
    license_violations, new_license_violations = _license_policy_delta(head, base)
    problems = _finding_gate_problems(added, severity)
    problems.extend(_maintainability_gate_problem(before, after, max_rating_drop))
    problems.extend(_objective_gate_problems(objectives, head_summary, base_summary))
    if fail_on_license_violations and new_license_violations:
        problems.append(f"{new_license_violations} new dependency licence policy violation(s).")
    return {
        "passed": not problems,
        "problems": problems,
        "new_findings": added,
        "finding_classification": _finding_classification(head, base, severity),
        "license_policy": {
            "violations": license_violations,
            "new_violations": new_license_violations,
            "enforced": fail_on_license_violations,
        },
        "maintainability": {"base": before, "head": after},
    }


def _finding_detail_url(report: dict[str, Any], finding: dict[str, Any]) -> str:
    repository = report.get("repository") if isinstance(report.get("repository"), dict) else {}
    name = str(repository.get("name") or "")
    if not name or len(name.split("/")) != 2:
        return ""
    scan = report.get("scan") if isinstance(report.get("scan"), dict) else {}
    provenance = scan.get("provenance") if isinstance(scan.get("provenance"), dict) else {}
    commit = str(provenance.get("commit") or "")
    if not commit:
        return ""
    from urllib.parse import quote

    location = str(finding.get("location") or "")
    path, separator, line = location.rpartition(":")
    if not separator or not line.isdigit():
        path, line = location, ""
    if not path or path.startswith("/") or ".." in path.split("/"):
        return ""
    url = f"https://github.com/{name}/blob/{commit}/{quote(path, safe='/')}"
    return f"{url}#L{line}" if line else url


def gate_markdown(result: dict[str, Any], report: dict[str, Any] | None = None) -> str:
    """Job-summary text for a gate result, including source links when provenance permits."""
    lines = ["## SecGuard pull-request gate", ""]
    lines.append("Passed: this change does not make the application worse." if result["passed"] else "Failed:")
    lines.extend(f"- {problem}" for problem in result["problems"])
    classification = result.get("finding_classification") or {}
    if classification:
        lines += [
            "",
            "Finding classification: "
            + ", ".join(
                f"{label} {classification.get(key, 0)}"
                for key, label in (
                    ("new", "new"),
                    ("existing", "existing"),
                    ("resolved", "resolved"),
                    ("suppressed", "suppressed"),
                    ("accepted_risk", "accepted-risk"),
                )
            )
            + ".",
        ]
    if result["new_findings"]:
        lines += ["", "| Severity | Rule | Finding | Location | Details |", "| --- | --- | --- | --- | --- |"]
        for finding in result["new_findings"][:50]:
            cells = {
                key: str(finding.get(key) or "").replace("|", "\\|").replace("\\n", " ")
                for key in ("severity", "rule_id", "title", "location")
            }
            detail_url = _finding_detail_url(report or {}, finding)
            details = f"[View]({detail_url})" if detail_url else "Unavailable"
            lines.append(
                "| {severity} | {rule_id} | {title} | `{location}` | {details} |".format(
                    **cells, details=details
                )
            )
    license_policy = result.get("license_policy", {})
    if license_policy.get("enforced"):
        lines += ["", f"Licence policy: {license_policy['new_violations']} new violation(s) (enforced)."]
    rating = result["maintainability"]
    if rating["base"] is not None and rating["head"] is not None:
        lines += ["", f"Maintainability: {rating['base']:.1f} → {rating['head']:.1f} stars."]
    return "\n".join(lines) + "\n"
