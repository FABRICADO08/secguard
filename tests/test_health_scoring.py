from backend.repository.health import SCORING_VERSION, grade, health_summary


CLEAN_METRICS = {
    "complex_code_ratio": 0,
    "duplication_ratio": 0,
    "docstring_coverage": 1,
    "type_annotation_coverage": 1,
    "has_readme": True,
    "has_web_api": False,
}


COMPLETE_COVERAGE = {
    "status": "completed",
    "coverage": {
        "advisory_status": "available",
        "unresolved_dependencies": 0,
        "unsupported_manifests": 0,
        "source_security": {"files_skipped": 0},
    },
}


def test_health_scores_expose_version_formula_and_measured_status():
    result = health_summary(
        [],
        {"freshness_index": 100},
        CLEAN_METRICS,
        COMPLETE_COVERAGE,
    )

    assert result["scoring_version"] == SCORING_VERSION
    for aspect in ("overall", "security", "open_source", "maintainability"):
        assert result[aspect]["score"] == 100
        assert result[aspect]["grade"] == "A"
        assert result[aspect]["status"] == "measured"
        assert result[aspect]["explanation"]["formula"]
        assert result[aspect]["explanation"]["drivers"] == []
        assert result[aspect]["explanation"]["strengths"]
        assert result[aspect]["explanation"]["limitations"] == []


def test_security_score_discloses_skipped_source_and_advisory_gaps():
    result = health_summary(
        [],
        {},
        CLEAN_METRICS,
        {
            "status": "partial",
            "coverage": {
                "advisory_status": "unavailable",
                "source_security": {"files_skipped": 3},
            },
        },
    )
    assert result["security"]["score"] == 100
    assert result["security"]["status"] == "partial"
    limitations = result["security"]["explanation"]["limitations"]
    assert any("source file(s) were skipped" in item for item in limitations)
    assert any("Advisory coverage is unavailable" in item for item in limitations)


def test_open_source_score_discloses_unresolved_and_unsupported_dependencies():
    result = health_summary(
        [],
        {},
        CLEAN_METRICS,
        {
            "status": "partial",
            "coverage": {
                "advisory_status": "unavailable",
                "unresolved_dependencies": 2,
                "unsupported_manifests": 1,
            },
        },
    )
    assert result["open_source"]["score"] == 100
    assert result["open_source"]["status"] == "partial"
    limitations = result["open_source"]["explanation"]["limitations"]
    assert any("could not be resolved" in item for item in limitations)
    assert any("unsupported manifest(s)" in item for item in limitations)

def test_missing_freshness_and_unmeasurable_metrics_are_not_silent_perfect_scores():
    result = health_summary([], {}, {"has_readme": True}, COMPLETE_COVERAGE)

    assert result["open_source"]["score"] == 100
    assert result["open_source"]["status"] == "partial"
    assert any("freshness was not measurable" in item for item in result["open_source"]["explanation"]["limitations"])
    assert result["maintainability"]["score"] == 100
    assert result["maintainability"]["status"] == "partial"
    assert len(result["maintainability"]["explanation"]["limitations"]) == 4


def test_score_explanations_identify_the_largest_negative_drivers():
    findings = [
        {
            "rule_id": "REPO-IAC-001",
            "title": "Container runs as root",
            "severity": "high",
            "location": "Dockerfile:8",
            "risk": {"score": 60},
        },
        {
            "rule_id": "REPO-DEP-001",
            "title": "Vulnerable package",
            "severity": "high",
            "location": "requirements.txt:1",
            "risk": {"score": 60},
        },
    ]
    result = health_summary(
        findings,
        {"freshness_index": 80},
        CLEAN_METRICS,
        COMPLETE_COVERAGE,
    )

    security_driver = result["security"]["explanation"]["drivers"][0]
    assert security_driver["rule_id"] == "REPO-IAC-001"
    assert security_driver["impact"] == -60
    assert security_driver["location"] == "Dockerfile:8"

    open_drivers = result["open_source"]["explanation"]["drivers"]
    assert open_drivers[0]["rule_id"] == "REPO-DEP-001"
    assert open_drivers[0]["impact"] == -7.5
    assert open_drivers[1]["rule_id"] == "FRESHNESS"
    assert open_drivers[1]["impact"] == -4


def test_overall_score_cap_prevents_other_dimensions_masking_security_risk():
    result = health_summary(
        [{"rule_id": "REPO-IAC-001", "severity": "critical", "risk": {"score": 90}}],
        {"freshness_index": 100},
        CLEAN_METRICS,
        COMPLETE_COVERAGE,
    )

    assert result["security"]["score"] == 10
    assert result["overall"]["score"] == 30
    assert "capped at security score + 20" in result["overall"]["explanation"]["formula"]


def test_unavailable_scan_is_explicitly_partial_in_health_results():
    result = health_summary(
        [],
        {"freshness_index": 100},
        CLEAN_METRICS,
        {"status": "unsupported", "coverage": {"advisory_status": "not_applicable"}},
    )

    assert result["security"]["status"] == "partial"
    assert result["open_source"]["status"] == "partial"
    assert any("unsupported" in item for item in result["security"]["explanation"]["limitations"])



def _portfolio_aspect(score, status="measured", drivers=None):
    return {
        "score": score,
        "status": status,
        "explanation": {"drivers": drivers or []},
    }


def _portfolio_system(name, overall, security, open_source, maintainability):
    return {
        "name": name,
        "health": {
            "overall": overall,
            "security": security,
            "open_source": open_source,
            "maintainability": maintainability,
        },
    }


def _assert_portfolio_dimension_results(result):
    assert result["security"]["score"] == 70
    assert result["security"]["status"] == "partial"
    assert result["open_source"]["score"] == 80
    assert result["open_source"]["status"] == "partial"
    assert result["maintainability"]["score"] == 90


def _assert_portfolio_overall_results(result):
    assert result["overall"]["score"] == 80
    assert result["overall"]["status"] == "partial"
    assert result["systems_total"] == 2
    assert result["systems_measured"] == 2
    assert result["security"]["explanation"]["limitations"]


def test_portfolio_health_averages_measured_dimensions_and_reports_gaps():
    from backend.repository.health import portfolio_health

    systems = [
        _portfolio_system(
            "api",
            _portfolio_aspect(70, drivers=[{"label": "API risk", "impact": -10}]),
            _portfolio_aspect(60),
            _portfolio_aspect(80),
            _portfolio_aspect(90),
        ),
        _portfolio_system(
            "worker",
            _portfolio_aspect(90, "partial"),
            _portfolio_aspect(80, "partial"),
            _portfolio_aspect(None, "unavailable"),
            _portfolio_aspect(90),
        ),
    ]
    result = portfolio_health(systems)
    _assert_portfolio_dimension_results(result)
    _assert_portfolio_overall_results(result)


def test_portfolio_health_does_not_invent_scores_when_every_system_is_unmeasured():
    from backend.repository.health import portfolio_health

    result = portfolio_health([{"name": "unknown", "health": {}}])

    assert result["overall"]["score"] is None
    assert result["overall"]["status"] == "unavailable"
    assert result["security"]["score"] is None
    assert result["systems_total"] == 1
    assert result["systems_measured"] == 0



def test_freshness_is_not_applicable_when_repository_has_no_dependencies():
    result = health_summary(
        [],
        {"known": 0, "freshness_index": None},
        CLEAN_METRICS,
        {
            "status": "completed",
            "coverage": {
                "dependencies": 0,
                "advisory_status": "not_applicable",
                "source_security": {"files_skipped": 0},
            },
        },
    )

    assert result["open_source"]["status"] == "measured"
    assert result["open_source"]["score"] == 100
    assert result["open_source"]["explanation"]["limitations"] == []



def test_health_grade_thresholds_are_stable_at_every_boundary():
    assert [grade(score) for score in (100, 90, 89, 80, 79, 70, 69, 60, 59, 0)] == [
        "A", "A", "B", "B", "C", "C", "D", "D", "F", "F"
    ]



def test_unscanned_portfolio_system_is_counted_as_missing_not_omitted():
    from backend.repository.health import portfolio_health

    measured = _portfolio_system(
        "scanned",
        _portfolio_aspect(80),
        _portfolio_aspect(80),
        _portfolio_aspect(80),
        _portfolio_aspect(80),
    )
    result = portfolio_health([
        measured,
        {"name": "not-yet-scanned", "health": None},
    ])

    assert result["systems_total"] == 2
    assert result["systems_measured"] == 1
    assert result["overall"]["score"] == 80
    assert result["overall"]["status"] == "partial"
    assert result["overall"]["explanation"]["limitations"]



def test_star_rating_is_a_stable_linear_presentation_of_health_score():
    clean = health_summary([], {"freshness_index": 100}, CLEAN_METRICS, COMPLETE_COVERAGE)
    middle = health_summary(
        [{"rule_id": "REPO-IAC-001", "risk": {"score": 50}}],
        {"freshness_index": 100},
        CLEAN_METRICS,
        COMPLETE_COVERAGE,
    )
    critical = health_summary(
        [{"rule_id": "REPO-IAC-001", "risk": {"score": 100}}],
        {"freshness_index": 100},
        CLEAN_METRICS,
        COMPLETE_COVERAGE,
    )

    assert clean["security"]["stars"] == 5.0
    assert middle["security"]["score"] == 50
    assert middle["security"]["stars"] == 2.8
    assert critical["security"]["score"] == 0
    assert critical["security"]["stars"] == 0.5
