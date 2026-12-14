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


def _take_matching_base(
    key: tuple[str, ...],
    remaining: Counter,
    unmatched: dict[tuple[str, ...], list[dict[str, Any]]],
) -> dict[str, Any] | None:
    if not remaining[key]:
        return None
    remaining[key] -= 1
    candidates = unmatched.get(key, [])
    return candidates.pop(0) if candidates else None


def _severity_increased(current: dict[str, Any], previous: dict[str, Any]) -> bool:
    current_rank = SEVERITY_RANK.get(str(current.get("severity") or ""), 0)
    previous_rank = SEVERITY_RANK.get(str(previous.get("severity") or ""), 0)
    return current_rank > previous_rank


def _compare_finding_sets(
    head: dict[str, Any], base: dict[str, Any], severity: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, int]:
    threshold = SEVERITY_RANK[severity]
    skip_mendix = not (base.get("mendix") or {}).get("analyzed")
    base_items = _gated(base.get("findings") or [], threshold, skip_mendix)
    head_items = _gated(head.get("findings") or [], threshold, skip_mendix)
    remaining = Counter(_identity(item) for item in base_items)
    unmatched: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for item in base_items:
        unmatched.setdefault(_identity(item), []).append(item)
    added, regressed, existing = [], [], 0
    for item in head_items:
        previous = _take_matching_base(_identity(item), remaining, unmatched)
        if previous is None:
            added.append(item)
        elif _severity_increased(item, previous):
            regressed.append(item)
        else:
            existing += 1
    return added, regressed, existing, sum(remaining.values())


def new_findings(
    head: dict[str, Any],
    base: dict[str, Any],
    severity: str = "high",
) -> list[dict[str, Any]]:
    """Find new findings and existing findings whose severity has increased."""
    if severity == "none":
        return []
    added, regressed, _, _ = _compare_finding_sets(head, base, severity)
    return added + regressed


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


def _is_accepted_risk(finding: dict[str, Any]) -> bool:
    """An explicitly accepted risk is reported but does not block a PR gate."""
    triage = finding.get("triage")
    return str(finding.get("status") or "") == "accepted_risk" or (
        isinstance(triage, dict) and str(triage.get("status") or "") == "accepted_risk"
    )


def _finding_gate_problems(findings: list[dict[str, Any]], severity: str) -> list[str]:
    blocking = [finding for finding in findings if not _is_accepted_risk(finding)]
    if not blocking:
        return []
    return [f"{len(blocking)} new finding(s) at or above {severity} severity."]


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


def _suppressed_count(report: dict[str, Any]) -> int:
    supply_chain = report.get("supply_chain")
    if not isinstance(supply_chain, dict):
        return 0
    suppressed = supply_chain.get("suppressed_findings")
    return len(suppressed) if isinstance(suppressed, list) else 0


def _accepted_risk_count(findings: list[dict[str, Any]]) -> int:
    def accepted(item: dict[str, Any]) -> bool:
        triage = item.get("triage")
        return str(item.get("status") or "") == "accepted_risk" or (
            isinstance(triage, dict) and str(triage.get("status") or "") == "accepted_risk"
        )

    return sum(accepted(item) for item in findings)


def _finding_classification(
    head: dict[str, Any], base: dict[str, Any], severity: str
) -> dict[str, int]:
    if severity == "none":
        added, regressed, existing, resolved = [], [], 0, 0
    else:
        added, regressed, existing, resolved = _compare_finding_sets(head, base, severity)
    active = added + regressed
    return {
        "new": len(added),
        "regressed": len(regressed),
        "existing": existing,
        "resolved": resolved,
        "suppressed": _suppressed_count(head),
        "accepted_risk": _accepted_risk_count(active),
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
    # Keep accepted-risk findings visible in the gate report and classification,
    # but do not fail the build for risks that have an explicit accepted-risk decision.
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
        "policy": {
            "new_severity": severity,
            "max_rating_drop": max_rating_drop,
            "objectives": {key: objectives[key] for key in sorted(objectives)},
            "fail_on_license_violations": bool(fail_on_license_violations),
        },
        "head": _report_audit_metadata(head),
        "baseline": _report_audit_metadata(base),
    }


def _report_audit_metadata(report: dict[str, Any]) -> dict[str, str]:
    name, commit = _repository_commit(report)
    scan = report.get("scan")
    scan = scan if isinstance(scan, dict) else {}
    return {
        "repository": name,
        "commit": commit,
        "scan_status": str(scan.get("status") or "unknown"),
        "coverage_status": str(scan.get("coverage_status") or "unknown"),
    }


def _repository_commit(report: dict[str, Any]) -> tuple[str, str]:
    repository = report.get("repository")
    scan = report.get("scan")
    provenance = scan.get("provenance") if isinstance(scan, dict) else None
    name = repository.get("name") if isinstance(repository, dict) else ""
    commit = provenance.get("commit") if isinstance(provenance, dict) else ""
    if not isinstance(name, str) or len(name.split("/")) != 2 or not isinstance(commit, str):
        return "", ""
    return name, commit


def _finding_path_line(finding: dict[str, Any]) -> tuple[str, str]:
    location = str(finding.get("location") or "")
    path, separator, line = location.rpartition(":")
    if separator and line.isdigit():
        return path, line
    return location, ""


def _finding_detail_url(report: dict[str, Any], finding: dict[str, Any]) -> str:
    name, commit = _repository_commit(report)
    path, line = _finding_path_line(finding)
    if not name or not commit or not path or path.startswith("/") or ".." in path.split("/"):
        return ""
    from urllib.parse import quote

    url = f"https://github.com/{name}/blob/{commit}/{quote(path, safe='/')}"
    return f"{url}#L{line}" if line else url


def _classification_line(classification: dict[str, int]) -> str:
    labels = (
        ("new", "new"),
        ("regressed", "regressed"),
        ("existing", "existing"),
        ("resolved", "resolved"),
        ("suppressed", "suppressed"),
        ("accepted_risk", "accepted-risk"),
    )
    parts = [f"{label} {classification.get(key, 0)}" for key, label in labels]
    return "Finding classification: " + ", ".join(parts) + "."


def _gate_header(result: dict[str, Any]) -> list[str]:
    status = "Passed: this change does not make the application worse." if result["passed"] else "Failed:"
    lines = ["## SecGuard pull-request gate", "", status]
    lines.extend(f"- {problem}" for problem in result["problems"])
    classification = result.get("finding_classification") or {}
    if classification:
        lines.extend(["", _classification_line(classification), ""])
    return lines


def _finding_row(finding: dict[str, Any], report: dict[str, Any]) -> str:
    keys = ("severity", "rule_id", "title", "location")
    cells = {key: str(finding.get(key) or "").replace("|", "\\|").replace("\n", " ") for key in keys}
    url = _finding_detail_url(report, finding)
    details = f"[View]({url})" if url else "Unavailable"
    return "| {severity} | {rule_id} | {title} | `{location}` | {details} |".format(**cells, details=details)


def _gate_findings_section(result: dict[str, Any], report: dict[str, Any]) -> list[str]:
    if not result["new_findings"]:
        return []
    rows = [
        "| Severity | Rule | Finding | Location | Details |",
        "| --- | --- | --- | --- | --- |",
    ]
    rows.extend(_finding_row(item, report) for item in result["new_findings"][:50])
    return ["", *rows]


def _gate_commit_lines(result: dict[str, Any]) -> list[str]:
    lines = []
    for label in ("baseline", "head"):
        source = result.get(label, {})
        repository = source.get("repository")
        commit = source.get("commit")
        if repository and commit:
            lines.append(f"{label.title()}: {repository}@{commit[:12]}")
    return lines


def _gate_policy_line(policy: dict[str, Any]) -> str:
    severity = policy.get("new_severity", "high")
    rating_drop = policy.get("max_rating_drop", 0.2)
    objectives = policy.get("objectives", {})
    objective_text = ", ".join(
        f"{key}={value:g}" for key, value in sorted(objectives.items()) if value is not None
    )
    details = f"new severity >= {severity}; max rating drop {rating_drop:g} stars"
    if objective_text:
        details += f"; objectives: {objective_text}"
    enforced = "enforced" if policy.get("fail_on_license_violations") else "not enforced"
    return f"Policy: {details}; licence violations {enforced}"


def _gate_license_lines(result: dict[str, Any]) -> list[str]:
    policy = result.get("license_policy", {})
    if not policy.get("enforced"):
        return []
    return ["", f"Licence policy: {policy['new_violations']} new violation(s) (enforced)."]


def _gate_rating_lines(result: dict[str, Any]) -> list[str]:
    rating = result["maintainability"]
    if rating["base"] is None or rating["head"] is None:
        return []
    return ["", f"Maintainability: {rating['base']:.1f} → {rating['head']:.1f} stars."]


def _gate_metadata_section(result: dict[str, Any]) -> list[str]:
    lines = _gate_commit_lines(result)
    policy = result.get("policy", {})
    if policy:
        lines.append(_gate_policy_line(policy))
    lines.extend(_gate_license_lines(result))
    lines.extend(_gate_rating_lines(result))
    return lines

def gate_markdown(result: dict[str, Any], report: dict[str, Any] | None = None) -> str:
    """Job-summary text for a gate result, including source links when provenance permits."""
    lines = _gate_header(result)
    lines.extend(_gate_findings_section(result, report or {}))
    lines.extend(_gate_metadata_section(result))
    return "\n".join(lines) + "\n"
