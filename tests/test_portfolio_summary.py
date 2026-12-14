from datetime import datetime, timezone

from backend.portfolio.summary import portfolio_summary, rating_for

TODAY = datetime(2026, 9, 21, tzinfo=timezone.utc)


def scan(
    identifier,
    url,
    moment,
    risk_score=0,
):
    return {
        "id": identifier,
        "name": url,
        "url": url,
        "platform": "Generic",
        "status": "discovered",
        "created_at": moment,
        "updated_at": moment,
        "risk_score": risk_score,
        "risk_grade": "C",
    }


def finding(rule_id, severity="high", location="/"):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "location": location,
        "title": rule_id,
    }


def summarize(applications, findings, **kwargs):
    return portfolio_summary(
        applications,
        lambda identifier: findings.get(identifier, []),
        today=TODAY,
        **kwargs,
    )


def test_a_rating_spans_five_stars_down_to_half_a_star():
    assert rating_for(0) == 5.0
    assert rating_for(100) == 0.5
    assert rating_for(50) == 2.8


def test_repeated_scans_of_one_target_collapse_into_one_system():
    applications = [
        scan("older", "https://app.test", "2026-08-01T00:00:00+00:00"),
        scan("newer", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]

    result = summarize(applications, {})

    assert [system["id"] for system in result["systems"]] == ["newer"]
    assert result["systems"][0]["scan_count"] == 2


def test_a_trailing_slash_does_not_split_a_system_in_two():
    applications = [
        scan("a", "https://app.test", "2026-08-01T00:00:00+00:00"),
        scan("b", "https://app.test/", "2026-09-01T00:00:00+00:00"),
    ]

    assert len(summarize(applications, {})["systems"]) == 1


def test_the_host_is_case_insensitive_but_the_path_is_not():
    applications = [
        scan("a", "https://APP.test/Admin", "2026-08-01T00:00:00+00:00"),
        scan("b", "https://app.test/Admin", "2026-09-01T00:00:00+00:00"),
        scan("c", "https://app.test/admin", "2026-09-02T00:00:00+00:00"),
    ]

    result = summarize(applications, {})

    assert len(result["systems"]) == 2
    assert sorted(
        system["scan_count"] for system in result["systems"]
    ) == [1, 2]


def test_a_default_port_does_not_split_a_system_in_two():
    applications = [
        scan("a", "https://app.test:443/", "2026-08-01T00:00:00+00:00"),
        scan("b", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]

    assert len(summarize(applications, {})["systems"]) == 1


def test_a_model_upload_name_is_not_read_as_a_host_and_port():
    applications = [
        scan(
            "a",
            "mendix-model://report:2026.json",
            "2026-08-01T00:00:00+00:00",
        ),
        scan(
            "b",
            "mendix-model://report:2027.json",
            "2026-09-01T00:00:00+00:00",
        ),
    ]

    result = summarize(applications, {})

    assert len(result["systems"]) == 2


def test_a_changed_redirect_target_keeps_one_system():
    applications = [
        {
            **scan("a", "https://old.test", "2026-08-01T00:00:00+00:00"),
            "requested_url": "http://app.test",
        },
        {
            **scan("b", "https://new.test", "2026-09-01T00:00:00+00:00"),
            "requested_url": "http://app.test",
        },
    ]

    result = summarize(applications, {})

    assert len(result["systems"]) == 1
    assert result["systems"][0]["scan_count"] == 2


def test_activity_compares_the_latest_scan_with_its_predecessor():
    applications = [
        scan("first", "https://app.test", "2026-08-01T00:00:00+00:00"),
        scan("second", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]

    findings = {
        "first": [finding("GEN-HDR-001"), finding("GEN-SES-001")],
        "second": [finding("GEN-HDR-001"), finding("GEN-CSP-001")],
    }

    activity = summarize(applications, findings)["systems"][0]["activity"]

    assert activity == {"new": 1, "existing": 1, "regressed": 0, "resolved": 1}


def test_every_scan_in_the_history_carries_its_own_comparison():
    applications = [
        scan("first", "https://app.test", "2026-07-01T00:00:00+00:00"),
        scan("second", "https://app.test", "2026-08-01T00:00:00+00:00"),
        scan("third", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]

    findings = {
        "first": [finding("GEN-HDR-001")],
        "second": [finding("GEN-HDR-001"), finding("GEN-CSP-001", "low")],
        "third": [finding("GEN-CSP-001", "low")],
    }

    history = summarize(applications, findings)["systems"][0]["history"]

    assert [entry["activity"] for entry in history] == [
        {"new": 1, "existing": 0, "regressed": 0, "resolved": 0},
        {"new": 1, "existing": 1, "regressed": 0, "resolved": 0},
        {"new": 0, "existing": 1, "regressed": 0, "resolved": 1},
    ]
    assert history[0]["severity_deltas"]["high"] == 0
    assert history[1]["severity_deltas"]["low"] == 1
    assert history[2]["severity_deltas"]["high"] == -1


def test_a_first_scan_reports_every_finding_as_new():
    applications = [
        scan("only", "https://app.test", "2026-09-01T00:00:00+00:00")
    ]

    findings = {"only": [finding("GEN-HDR-001")]}

    activity = summarize(applications, findings)["systems"][0]["activity"]

    assert activity == {"new": 1, "existing": 0, "regressed": 0, "resolved": 0}


def test_severity_deltas_are_measured_against_the_previous_scan():
    applications = [
        scan("first", "https://app.test", "2026-08-01T00:00:00+00:00"),
        scan("second", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]

    findings = {
        "first": [finding("GEN-HDR-001", "critical")],
        "second": [
            finding("GEN-HDR-001", "critical"),
            finding("GEN-CSP-001", "critical"),
        ],
    }

    system = summarize(applications, findings)["systems"][0]

    assert system["severity_deltas"]["critical"] == 1
    assert system["severity_counts"]["critical"] == 2


def test_the_trend_buckets_each_scan_into_the_month_it_ran():
    applications = [
        scan("first", "https://app.test", "2026-08-01T00:00:00+00:00"),
        scan("second", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]

    findings = {
        "first": [finding("GEN-HDR-001"), finding("GEN-SES-001")],
        "second": [finding("GEN-HDR-001")],
    }

    trend = {
        entry["month"]: entry
        for entry in summarize(applications, findings)["trend"]
    }

    assert len(trend) == 12
    assert trend["2026-08"]["new"] == 2
    assert trend["2026-09"] == {
        "month": "2026-09",
        "scans": 1,
        "systems_with_severity_history": 1,
        "severity_counts": {
            "critical": 0, "high": 1, "medium": 0, "low": 0, "informational": 0,
        },
        "severity_deltas": {
            "critical": 0, "high": -1, "medium": 0, "low": 0, "informational": 0,
        },
        "new": 0,
        "existing": 1,
        "regressed": 0,
        "resolved": 1,
        "partial_scans": 0,
        "incomplete_scans": 0,
    }
    assert trend["2026-07"]["new"] == 0


def test_the_trend_window_ends_on_the_current_month():
    months = [entry["month"] for entry in summarize([], {})["trend"]]

    assert months[-1] == "2026-09"
    assert months[0] == "2025-10"


def test_scans_older_than_the_window_stay_out_of_the_trend():
    applications = [
        scan("ancient", "https://app.test", "2024-01-01T00:00:00+00:00")
    ]

    result = summarize(applications, {"ancient": [finding("GEN-HDR-001")]})

    assert sum(entry["new"] for entry in result["trend"]) == 0
    assert result["systems"][0]["total_findings"] == 1


def test_totals_aggregate_every_system():
    applications = [
        scan("a", "https://a.test", "2026-09-01T00:00:00+00:00", 90),
        scan("b", "https://b.test", "2026-09-02T00:00:00+00:00", 10),
    ]

    findings = {
        "a": [finding("GEN-HDR-001", "critical")],
        "b": [finding("GEN-SES-001", "low")],
    }

    totals = summarize(applications, findings)["totals"]

    assert totals["systems"] == 2
    assert totals["findings"] == 2
    assert totals["severity_counts"]["critical"] == 1
    assert totals["severity_counts"]["low"] == 1
    assert totals["activity"]["new"] == 2


def test_systems_are_ranked_by_risk():
    applications = [
        scan("low", "https://b.test", "2026-09-01T00:00:00+00:00", 10),
        scan("high", "https://a.test", "2026-09-01T00:00:00+00:00", 90),
    ]

    result = summarize(applications, {})

    assert [system["id"] for system in result["systems"]] == [
        "high",
        "low",
    ]



def test_partial_scans_never_report_missing_findings_as_resolved_or_improved():
    applications = [
        scan("complete", "https://app.test", "2026-08-01T00:00:00+00:00", 70),
        {**scan("partial", "https://app.test", "2026-09-01T00:00:00+00:00", 20), "status": "partial"},
        scan("complete-next", "https://app.test", "2026-09-15T00:00:00+00:00", 10),
    ]
    findings = {
        "complete": [finding("GEN-HDR-001", "high"), finding("GEN-SES-001", "critical")],
        "partial": [finding("GEN-HDR-001", "high")],
        "complete-next": [finding("GEN-HDR-001", "high")],
    }

    system = summarize(applications, findings)["systems"][0]
    partial, completed = system["history"][-2:]

    assert partial["activity"] == {"new": 0, "existing": 1, "regressed": 0, "resolved": 0}
    assert partial["severity_deltas"]["critical"] == 0
    assert partial["comparable"] is False
    assert "Incomplete scan" in partial["coverage_note"]
    assert completed["activity"] == {"new": 0, "existing": 1, "regressed": 0, "resolved": 1}
    assert completed["comparable"] is True


def test_monthly_trend_counts_partial_scans_without_counting_missing_findings_as_resolved():
    applications = [
        scan("complete", "https://app.test", "2026-08-01T00:00:00+00:00"),
        {**scan("partial", "https://app.test", "2026-09-01T00:00:00+00:00"), "status": "partial"},
    ]
    findings = {
        "complete": [finding("GEN-HDR-001"), finding("GEN-SES-001")],
        "partial": [finding("GEN-HDR-001")],
    }

    trend = {entry["month"]: entry for entry in summarize(applications, findings)["trend"]}

    assert trend["2026-09"]["partial_scans"] == 1
    assert trend["2026-09"]["systems_with_severity_history"] == 1
    assert trend["2026-09"]["severity_counts"]["high"] == 2
    assert trend["2026-09"]["severity_deltas"]["high"] == 0
    assert trend["2026-09"]["regressed"] == 0
    assert trend["2026-09"]["resolved"] == 0
    assert trend["2026-09"]["existing"] == 1



def test_severity_increase_is_classified_as_regression_not_persistence():
    applications = [
        scan("before", "https://app.test", "2026-08-01T00:00:00+00:00"),
        scan("after", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]
    findings = {
        "before": [finding("GEN-AUTH-001", "medium")],
        "after": [finding("GEN-AUTH-001", "critical")],
    }

    system = summarize(applications, findings)["systems"][0]

    assert system["activity"] == {
        "new": 0,
        "existing": 0,
        "regressed": 1,
        "resolved": 0,
    }
    assert system["history"][-1]["activity"]["regressed"] == 1


def test_severity_reduction_remains_persistent_not_regressed():
    applications = [
        scan("before", "https://app.test", "2026-08-01T00:00:00+00:00"),
        scan("after", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]
    findings = {
        "before": [finding("GEN-AUTH-001", "critical")],
        "after": [finding("GEN-AUTH-001", "medium")],
    }

    activity = summarize(applications, findings)["systems"][0]["activity"]

    assert activity == {
        "new": 0,
        "existing": 1,
        "regressed": 0,
        "resolved": 0,
    }



def test_score_and_component_deltas_compare_only_with_complete_scan_baseline():
    applications = [
        {
            **scan("complete", "https://repo.test", "2026-08-01T00:00:00+00:00", 40),
            "component_exposure": {"available": True, "components": 10, "vulnerabilities": 2, "affected_components": 1},
        },
        {
            **scan("partial", "https://repo.test", "2026-09-01T00:00:00+00:00", 10),
            "status": "partial",
            "component_exposure": {"available": True, "components": 3, "vulnerabilities": 0, "affected_components": 0},
        },
        {
            **scan("complete-next", "https://repo.test", "2026-09-15T00:00:00+00:00", 55),
            "component_exposure": {"available": True, "components": 12, "vulnerabilities": 3, "affected_components": 2},
        },
    ]

    system = summarize(applications, {})["systems"][0]
    partial, completed = system["history"][-2:]

    assert partial["risk_score_delta"] is None
    assert partial["component_delta"] is None
    assert completed["risk_score_delta"] == 15
    assert completed["component_delta"] == {
        "components": 2,
        "vulnerabilities": 1,
        "affected_components": 1,
    }



def test_portfolio_component_exposure_aggregates_known_inventory_only():
    applications = [
        {
            **scan("repo", "https://repo.test", "2026-09-01T00:00:00+00:00"),
            "component_exposure": {
                "available": True,
                "components": 20,
                "vulnerabilities": 3,
                "affected_components": 2,
            },
        },
        scan("web", "https://web.test", "2026-09-02T00:00:00+00:00"),
    ]

    totals = summarize(applications, {})["totals"]["component_exposure"]

    assert totals == {
        "systems_with_inventory": 1,
        "systems_with_vulnerability_data": 1,
        "components": 20,
        "vulnerabilities": 3,
        "affected_components": 2,
    }



def test_system_history_exposes_oldest_and_latest_retained_scan_dates():
    applications = [
        scan("first", "https://app.test", "2026-07-01T00:00:00+00:00"),
        scan("second", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]

    system = summarize(applications, {})["systems"][0]

    assert system["history_start"] == "2026-07-01T00:00:00+00:00"
    assert system["history_end"] == "2026-09-01T00:00:00+00:00"
    assert system["scan_count"] == 2



def test_portfolio_history_includes_health_dimensions_and_monthly_scan_counts():
    applications = [
        {
            **scan("scan-a", "https://app.test", "2026-09-01T00:00:00+00:00", 30),
            "health": {
                "overall": {"score": 80, "grade": "B"},
                "security": {"score": 75, "grade": "B"},
                "open_source": {"score": 90, "grade": "A"},
            },
            "maintainability": 4.2,
        },
        {
            **scan("scan-b", "https://app.test", "2026-09-10T00:00:00+00:00", 25),
            "health": {
                "overall": {"score": 85, "grade": "A"},
                "security": {"score": 80, "grade": "A"},
                "open_source": {"score": 92, "grade": "A"},
            },
            "maintainability": 4.4,
        },
    ]

    result = summarize(applications, {})
    system = result["systems"][0]

    assert system["history"][-1]["health"]["overall"]["score"] == 85
    assert system["history"][-1]["maintainability"] == 4.4
    assert result["trend"][-1]["scans"] == 2



def test_history_retains_severity_counts_and_signed_deltas_for_dashboard_trends():
    applications = [
        scan("baseline", "https://app.test", "2026-08-01T00:00:00+00:00"),
        scan("current", "https://app.test", "2026-09-01T00:00:00+00:00"),
    ]
    findings = {
        "baseline": [finding("GEN-AUTH-001", "medium")],
        "current": [finding("GEN-AUTH-001", "high"), finding("GEN-XSS-001", "critical")],
    }

    history = summarize(applications, findings)["systems"][0]["history"]

    assert history[-1]["severity_counts"]["critical"] == 1
    assert history[-1]["severity_counts"]["high"] == 1
    assert history[-1]["severity_deltas"]["critical"] == 1
    assert history[-1]["severity_deltas"]["medium"] == -1



def test_partial_first_scan_has_no_inferred_risk_baseline_or_finding_movement():
    applications = [
        {**scan("partial-first", "https://new-app.test", "2026-09-01T00:00:00+00:00"), "status": "partial"},
    ]
    findings = {"partial-first": [finding("GEN-HDR-001", "high")]}

    summary = summarize(applications, findings)
    system = summary["systems"][0]

    assert system["metrics_available"] is False
    assert system["risk_score"] is None
    assert system["rating"] is None
    assert summary["totals"]["rating"] is None
    assert system["activity"] == {"new": 0, "existing": 0, "regressed": 0, "resolved": 0}
