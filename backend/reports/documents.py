"""PDF management reports for one application and for the whole portfolio."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.portfolio.objectives import SEVERITY_RANK, evaluate
from backend.reports.pdf import Document

MAX_FINDINGS = 40
_SEVERITIES = ("critical", "high", "medium", "low")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _score(aspect: dict[str, Any] | None) -> str:
    aspect = aspect or {}
    if aspect.get("score") is None:
        return "-"
    return f"{aspect['score']} ({aspect.get('grade', '-')})"


def _stars(value: Any) -> str:
    return "-" if value is None else f"{float(value):.1f} stars"


def _value(value: Any) -> str:
    if value is None:
        return "-"
    return str(int(value)) if float(value).is_integer() else f"{float(value):.1f}"


def _status(met: bool | None) -> str:
    return "Not measured" if met is None else "Met" if met else "Missed"


def scan_summary(application: dict[str, Any]) -> dict[str, Any]:
    """The objective-relevant fields of a stored application record."""
    repository = application.get("repository") or {}
    return {
        "severity_counts": (application.get("security") or {}).get("severity_counts") or {},
        "maintainability": (repository.get("maintainability") or {}).get("rating"),
        "health": repository.get("health") or {},
        "license_policy": repository.get("license_policy") or {},
    }


def _header(document: Document, name: str, application: dict[str, Any]) -> None:
    repository = application.get("repository") or {}
    meta = repository.get("repository") or {}
    document.heading(name, 20)
    details = [f"Generated {_now()}"]
    if meta.get("name"):
        details.append(f"GitHub {meta['name']}")
    if meta.get("commit"):
        details.append(f"commit {str(meta['commit'])[:12]}")
    scanned = repository.get("generated_at") or application.get("updated_at")
    if scanned:
        details.append(f"scanned {str(scanned)[:16].replace('T', ' ')}")
    document.paragraph(" · ".join(details), 9)


def _health(document: Document, application: dict[str, Any]) -> None:
    repository = application.get("repository") or {}
    health = repository.get("health") or {}
    counts = (application.get("security") or {}).get("severity_counts") or {}
    document.heading("Health")
    document.tiles(
        [
            ("Overall health", _score(health.get("overall"))),
            ("Security", _score(health.get("security"))),
            ("Open source", _score(health.get("open_source"))),
            ("Maintainability", _stars((repository.get("maintainability") or {}).get("rating"))),
        ]
    )
    document.tiles([(severity.capitalize(), str(counts.get(severity, 0))) for severity in _SEVERITIES])



def _low_code_health_heading(document: Document, health: dict[str, Any]) -> None:
    score = health.get("score")
    score_label = "-" if score is None else f"{score}/100"
    document.heading("Low-code model health")
    document.paragraph(
        f"{health.get('platform') or 'Low-code'} · "
        f"{str(health.get('status') or 'unavailable').title()} · "
        f"Grade {health.get('grade') or '-'}",
        10,
    )
    document.tiles([
        ("Model health score", score_label),
        ("Evidence status", str(health.get("status") or "unavailable").title()),
    ])


def _low_code_project_health(document: Document, projects: Any) -> None:
    if not isinstance(projects, list) or not projects:
        return
    rows = []
    for item in projects[:50]:
        item_health = item.get("health") or {}
        score = item_health.get("score")
        rows.append([
            str(item.get("path") or "Mendix project"),
            "-" if score is None else f"{score}/100",
            str(item_health.get("status") or "unavailable").title(),
            str(item_health.get("grade") or "-"),
        ])
    document.table(
        ["Mendix project", "Score", "Status", "Grade"],
        rows,
        [0.46, 0.16, 0.22, 0.16],
    )


def _low_code_dimension_health(document: Document, dimensions: Any) -> None:
    if not isinstance(dimensions, dict) or not dimensions:
        return
    rows = [
        [
            name.replace("_", " ").title(),
            "-" if value.get("score") is None else f"{value.get('score')}/100",
            str(value.get("status") or "unavailable").title(),
        ]
        for name, value in dimensions.items()
        if isinstance(value, dict)
    ]
    if rows:
        document.table(
            ["Dimension", "Score", "Status"],
            rows,
            [0.5, 0.22, 0.28],
        )


def _low_code_health_limitations(document: Document, limitations: Any) -> None:
    if not isinstance(limitations, list) or not limitations:
        return
    document.paragraph(
        "Coverage limitations: " + "; ".join(str(item) for item in limitations[:5]),
        9,
    )


def _low_code_health(document: Document, application: dict[str, Any]) -> None:
    health = (application.get("health") or {}).get("low_code")
    if not isinstance(health, dict):
        return
    _low_code_health_heading(document, health)
    project = health.get("project")
    if project:
        document.paragraph(f"Model project: {project}", 9)
    _low_code_project_health(document, health.get("projects"))
    _low_code_dimension_health(document, health.get("dimensions"))
    _low_code_health_limitations(document, health.get("limitations"))


def _low_code_recommendation_row(item: dict[str, Any]) -> list[str]:
def _low_code_recommendation_row(item: dict[str, Any]) -> list[str]:
    verification = item.get("verification_step") or {}
    action = item.get("action") or item.get("recommendation") or "Review the finding evidence."
    verify = verification.get("step") or "Re-run the platform model analysis."
    expected = verification.get("expected_result")
    if expected:
        verify = f"{verify} Expected result: {expected}"
    rule_id = str(item.get("rule_id") or "")
    title = str(item.get("title") or "Platform recommendation")
    label = f"{rule_id}: {title}" if rule_id else title
    return [label, str(action), str(verify)]


def _platform_rule_prefix(application: dict[str, Any]) -> str:
    health = application.get("health") or {}
    low_code = health.get("low_code") or {}
    return "MXSEC-" if low_code.get("platform") == "Mendix" else "OSSEC-"


def _recommendation_matches_platform(item: Any, prefix: str) -> bool:
    if not isinstance(item, dict):
        return False
    rule_id = str(item.get("rule_id") or "")
    return rule_id.startswith(prefix)


def _matching_platform_recommendations(
    recommendations: Any, prefix: str
) -> list[dict[str, Any]]:
    if not isinstance(recommendations, list):
        return []
    matches = []
    for item in recommendations:
        if _recommendation_matches_platform(item, prefix):
            matches.append(item)
        if len(matches) == 12:
            break
    return matches


def _platform_recommendations(application: dict[str, Any]) -> list[dict[str, Any]]:
    security = application.get("security") or {}
    recommendations = security.get("recommendations")
    prefix = _platform_rule_prefix(application)
    return _matching_platform_recommendations(recommendations, prefix)


def _low_code_recommendations(document: Document, application: dict[str, Any]) -> None:
    items = _platform_recommendations(application)
    if not items:
        return
    document.heading("Platform remediation and verification")
    document.table(
        ["Finding", "Recommended remediation", "Verification"],
        [_low_code_recommendation_row(item) for item in items],
        [0.23, 0.39, 0.38],
    )
    for item in items:
        verification = item.get("verification_step") or {}
        expected = str(verification.get("expected_result") or "").strip()
        if expected:
            document.paragraph(f"Expected result: {expected}", 9)


def _objectives(document: Document, application: dict[str, Any], objectives: dict[str, Any]) -> None:
    status = evaluate(objectives, scan_summary(application))
    document.heading("Objectives")
    if not status["results"]:
        document.paragraph("No objectives are configured.", 10)
        return
    document.paragraph(f"Overall: {_status(status['met'])}", 10)
    document.gap(4)
    document.table(
        ["Objective", "Target", "Actual", "Status"],
        [[result["label"], _value(result["target"]), _value(result["actual"]), _status(result["met"])] for result in status["results"]],
        [0.46, 0.16, 0.16, 0.22],
    )


def _open_source(document: Document, application: dict[str, Any]) -> None:
    repository = application.get("repository") or {}
    dependencies = repository.get("dependencies") or []
    vulnerable = [dependency for dependency in dependencies if dependency.get("vulnerabilities")]
    document.heading("Open source")
    policy = repository.get("license_policy") or {}
    document.paragraph(
        f"{len(dependencies)} dependencies, {len(vulnerable)} with known vulnerabilities "
        f"({len(repository.get('vulnerabilities') or [])} advisories).",
        10,
    )
    document.tiles([
        ("Policy violations", str(policy.get("violations", 0))),
        ("Review required", str(policy.get("review_required", 0))),
        ("Exceptions", str(policy.get("exceptions", 0))),
    ])


def _findings(document: Document, application: dict[str, Any]) -> None:
    findings = sorted(
        (application.get("security") or {}).get("findings") or [],
        key=lambda finding: -SEVERITY_RANK.get(str(finding.get("severity")), 0),
    )
    document.heading(f"Findings ({len(findings)})")
    if not findings:
        document.paragraph("No findings.", 10)
        return
    document.table(
        ["Severity", "Finding", "Location"],
        [
            [str(finding.get("severity", "")).capitalize(), str(finding.get("title", "")), str(finding.get("location") or "-")]
            for finding in findings[:MAX_FINDINGS]
        ],
        [0.13, 0.52, 0.35],
    )
    if len(findings) > MAX_FINDINGS:
        document.gap(4)
        document.paragraph(f"...and {len(findings) - MAX_FINDINGS} more; see SecGuard for the full list.", 9)


def application_report(name: str, application: dict[str, Any], objectives: dict[str, Any]) -> bytes:
    document = Document(f"{name} - SecGuard application report")
    _header(document, name, application)
    _health(document, application)
    _low_code_health(document, application)
    _low_code_recommendations(document, application)
    _objectives(document, application, objectives)
    _open_source(document, application)
    _findings(document, application)
    return document.render()


def _scan_coverage_label(status: Any) -> str:
    value = str(status or "").lower()
    return value.title() if value in {"partial", "failed", "cancelled", "unsupported", "unknown"} else "Complete"


def _portfolio_metric_cell(scan: dict[str, Any], value: Any) -> str:
    return str(value) if scan.get("metrics_available", True) else "Unavailable"


def _portfolio_row(row: dict[str, Any]) -> list[str]:
    scan = row["scan"]
    if scan is None:
        return [row["name"], "Not scanned", "-", "-", "-", "-", "-", "-", "-", "-"]
    counts = scan["severity_counts"] or {}
    activity = scan.get("activity") or {}
    return [
        row["name"],
        str(scan.get("scan_date") or "-")[:10],
        _scan_coverage_label(scan.get("status")),
        _portfolio_metric_cell(scan, scan.get("risk_score")),
        _portfolio_metric_cell(scan, _score((scan["health"] or {}).get("overall"))),
        _portfolio_metric_cell(scan, counts.get("critical", 0)),
        _portfolio_metric_cell(scan, counts.get("high", 0)),
        _portfolio_metric_cell(scan, activity.get("new", 0)),
        _portfolio_metric_cell(scan, activity.get("resolved", 0)),
        _status(row["objectives"]["met"]),
    ]

def _total(rows: list[dict[str, Any]], severity: str) -> int:
    return sum((row["scan"]["severity_counts"] or {}).get(severity, 0) for row in rows)


def _portfolio_report_sets(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    scanned = [row for row in rows if row["scan"] is not None]
    measured = [row for row in scanned if row["objectives"]["met"] is not None]
    meeting = [row for row in measured if row["objectives"]["met"]]
    return scanned, measured, meeting


def _portfolio_policy_violations(scanned: list[dict[str, Any]]) -> int:
    return sum((row["scan"].get("license_policy") or {}).get("violations", 0) for row in scanned)


def _portfolio_dimension_score(scanned, dimension: str) -> tuple[int | None, int]:
    values = [
        float(((row["scan"].get("health") or {}).get(dimension) or {}).get("score"))
        for row in scanned
        if isinstance(((row["scan"].get("health") or {}).get(dimension) or {}).get("score"), (int, float))
    ]
    return (round(sum(values) / len(values)), len(values)) if values else (None, 0)


def _portfolio_summary(document: Document, rows, scanned, measured, meeting) -> None:
    policy_violations = _portfolio_policy_violations(scanned)
    incomplete = sum(
        _scan_coverage_label(row["scan"].get("status")) != "Complete"
        for row in scanned
    )
    document.heading("Summary")
    document.tiles([
        ("Applications", str(len(rows))),
        ("Meeting objectives", f"{len(meeting)} of {len(measured)}"),
        ("Critical findings", str(_total(scanned, "critical"))),
        ("High findings", str(_total(scanned, "high"))),
        ("Incomplete scans", str(incomplete)),
    ])
    dimension_labels = (
        ("overall", "Overall"),
        ("security", "Security"),
        ("open_source", "Open source"),
        ("maintainability", "Maintainability"),
    )
    dimension_summary = []
    for key, label in dimension_labels:
        score, measured_count = _portfolio_dimension_score(scanned, key)
        value = f"{score}/100" if score is not None else "Unavailable"
        dimension_summary.append(f"{label}: {value} ({measured_count}/{len(rows)} measured)")
    document.paragraph("Health dimensions · " + " · ".join(dimension_summary), 9)
    document.paragraph(f"Licence policy violations: {policy_violations}", 9)


def _portfolio_applications_table(document: Document, rows: list[dict[str, Any]]) -> None:
    document.heading("Applications")
    if not rows:
        document.paragraph("No systems matched the selected filters.", 9)
        return
    report_rows = [
        _portfolio_row(row) if row["scan"] is not None
        else [row["name"], "Not scanned", "-", "-", "-", "-", "-", "-", "-", "-"]
        for row in rows
    ]
    document.table(
        ["Application", "Scan date", "Coverage", "Risk score", "Health", "Critical", "High", "New", "Resolved", "Objectives"],
        report_rows,
        [0.20, 0.08, 0.08, 0.08, 0.12, 0.07, 0.07, 0.08, 0.08, 0.14],
    )

def _portfolio_finding_actions(scanned: list[dict[str, Any]]) -> list[str]:
    critical = _total(scanned, "critical")
    high = _total(scanned, "high")
    if not (critical or high):
        return []
    return [f"Prioritise remediation of {critical} critical and {high} high findings, starting with the highest-risk systems."]


def _portfolio_objective_actions(scanned: list[dict[str, Any]]) -> list[str]:
    missed = sum(
        result.get("met") is False
        for row in scanned
        for result in (row.get("objectives", {}).get("results") or [])
    )
    if not missed:
        return []
    return [f"Review {missed} missed objective results with the accountable system owners."]


def _portfolio_scan_actions(rows: list[dict[str, Any]], scanned: list[dict[str, Any]]) -> list[str]:
    incomplete = sum(_scan_coverage_label(row["scan"].get("status")) != "Complete" for row in scanned)
    unscanned = max(0, len(rows) - len(scanned))
    actions = []
    if incomplete:
        actions.append(f"Investigate or rerun {incomplete} incomplete scans before treating their systems as healthy.")
    if unscanned:
        actions.append(f"Register or rerun {unscanned} systems with no usable scan before drawing portfolio-wide conclusions.")
    return actions


def _portfolio_policy_actions(scanned: list[dict[str, Any]]) -> list[str]:
    violations = _portfolio_policy_violations(scanned)
    if not violations:
        return []
    return [f"Resolve or formally review {violations} licence-policy violations."]


def _portfolio_management_action_items(rows: list[dict[str, Any]], scanned: list[dict[str, Any]]) -> list[str]:
    return (
        _portfolio_finding_actions(scanned)
        + _portfolio_objective_actions(scanned)
        + _portfolio_scan_actions(rows, scanned)
        + _portfolio_policy_actions(scanned)
    )


def _portfolio_management_actions(document: Document, rows: list[dict[str, Any]], scanned: list[dict[str, Any]]) -> None:
    document.heading("Management actions")
    actions = _portfolio_management_action_items(rows, scanned)
    for action in actions or ["No immediate action is flagged by the current measured data. Continue scheduled scans and review the next reporting period."]:
        document.paragraph(f"- {action}", 9)


def _portfolio_material_risks(document: Document, risks: list[dict[str, Any]]) -> None:
    document.heading("Material risks")
    if not risks:
        document.paragraph(
            "No critical or high findings were returned by the available scans. Unscanned or incomplete systems are not evidence of no risk.",
            9,
        )
        return
    document.table(
        ["System", "Severity", "Risk", "Rule"],
        [[
            str(item.get("system") or "Unknown"),
            str(item.get("severity") or "").upper(),
            str(item.get("title") or "Untitled finding"),
            str(item.get("rule_id") or "-"),
        ] for item in risks[:25]],
        [0.22, 0.10, 0.50, 0.18],
    )
    if len(risks) > 25:
        document.paragraph(f"Showing the 25 highest-priority material risks of {len(risks)} in scope.", 8)


def _portfolio_ownership_table(document: Document, rows: list[dict[str, Any]]) -> None:
    document.heading("Accountable ownership")
    ownership_rows = []
    for row in rows:
        assignments = row.get("ownership") or []
        if not assignments:
            ownership_rows.append([row["name"], "Unassigned", "-", "-"])
            continue
        for assignment in assignments:
            ownership_rows.append([
                row["name"],
                str(assignment.get("team") or "Unassigned"),
                str(assignment.get("business_unit") or "-"),
                str(assignment.get("owner") or "-"),
            ])
    if not ownership_rows:
        document.paragraph("No systems matched the selected report scope.", 9)
        return
    document.table(
        ["System", "Team", "Business unit", "Accountable owner"],
        ownership_rows,
        [0.32, 0.23, 0.23, 0.22],
    )


def _portfolio_trend_tables(document: Document, trend: list[dict[str, Any]]) -> None:
    if not trend:
        return
    document.heading("Monthly portfolio movement")
    document.table(
        ["Month", "Scans", "New", "Persistent", "Regressed", "Resolved", "Partial"],
        [[
            str(item.get("month", "")),
            str(item.get("scans", 0)),
            str(item.get("new", 0)),
            str(item.get("existing", 0)),
            str(item.get("regressed", 0)),
            str(item.get("resolved", 0)),
            str(item.get("partial_scans", 0)),
        ] for item in trend],
        [0.16, 0.12, 0.12, 0.16, 0.14, 0.14, 0.16],
    )
    document.heading("Monthly severity posture")
    document.table(
        ["Month", "Systems with history", "Critical", "High", "Medium", "Low", "Informational"],
        [[
            str(item.get("month", "")),
            str(item.get("systems_with_severity_history", 0)),
            *[
                str((item.get("severity_counts") or {}).get(key, 0))
                for key in ("critical", "high", "medium", "low", "informational")
            ],
        ] for item in trend],
        [0.15, 0.19, 0.11, 0.11, 0.11, 0.11, 0.22],
    )
    document.heading("Monthly severity deltas")
    document.table(
        ["Month", "Critical Δ", "High Δ", "Medium Δ", "Low Δ", "Informational Δ"],
        [[
            str(item.get("month", "")),
            *[
                str((item.get("severity_deltas") or {}).get(key, 0))
                for key in ("critical", "high", "medium", "low", "informational")
            ],
        ] for item in trend],
        [0.18, 0.16, 0.16, 0.16, 0.16, 0.18],
    )


def portfolio_report(
    rows: list[dict[str, Any]],
    title: str = "Portfolio report",
    context: dict[str, Any] | None = None,
    trend: list[dict[str, Any]] | None = None,
    material_risks: list[dict[str, Any]] | None = None,
) -> bytes:
    """Render a filtered portfolio report with trend, risks, ownership and metric context."""
    context = context or {}
    trend = trend or []
    scanned, measured, meeting = _portfolio_report_sets(rows)
    document = Document(f"SecGuard {title[:1].lower()}{title[1:]}")
    document.heading(title, 20)
    document.paragraph(
        f"Generated {context.get('generated_at') or _now()} · {len(scanned)} of {len(rows)} systems scanned",
        9,
    )
    document.paragraph(
        f"Scope: {context.get('filter', 'all')} · Search: {context.get('search') or 'none'} · "
        f"Period: last {context.get('period_months', 12)} months · "
        f"Data freshness: {context.get('freshness') or 'unknown'}",
        9,
    )
    document.paragraph(str(context.get("metric_definitions") or "Risk score is 0–100; higher values indicate greater risk."), 8)
    _portfolio_summary(document, rows, scanned, measured, meeting)
    _portfolio_management_actions(document, rows, scanned)
    _portfolio_trend_tables(document, trend)
    _portfolio_material_risks(document, material_risks or [])
    _portfolio_ownership_table(document, rows)
    _portfolio_applications_table(document, rows)
    return document.render()
