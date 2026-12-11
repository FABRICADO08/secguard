from datetime import date

from backend.portfolio.oversight import Sources, add_oversight

TODAY = date(2026, 12, 8)


def _summary():
    counts = {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}
    return {
        "systems": [
            {"id": "a", "severity_counts": dict(counts), "total_findings": 1, "metrics_available": True, "risk_score": 25, "health": {"overall": {"score": 80}}, "maintainability": {"rating": 4}},
            {"id": "b", "severity_counts": dict(counts), "total_findings": 2, "metrics_available": True, "risk_score": 40, "health": {"overall": {"score": 60}}, "maintainability": {"rating": 3}},
        ],
        "totals": {},
    }


def _finding(identifier):
    detected = "2026-01-01" if identifier == "a" else "2026-12-07"
    return {"id": identifier, "rule_id": "r", "severity": "critical", "title": identifier, "detected_at": detected}


def _run(records):
    apps = {
        "a": {"id": "a", "repository": "Acme/Web", "health": {"overall": {"score": 80}}},
        "b": {"id": "b", "repository": "acme/api", "health": {"overall": {"score": 60}}},
    }
    teams = [
        {"id": "web", "name": "Web", "business_unit": "Retail", "applications": ["acme/web"]},
        {"id": "empty", "name": "Empty", "applications": []},
    ]
    sources = Sources(
        lambda key: apps[key],
        lambda key: [_finding(key)],
        lambda key: records,
        lambda application: application["repository"],
        {"max_critical": 0, "min_health": 70},
    )
    return add_oversight(_summary(), sources, teams, TODAY)


def test_systems_get_their_teams_case_insensitively():
    result = _run({})
    assert result["systems"][0]["teams"] == ["Web"]
    assert result["systems"][1]["teams"] == []


def _team_rollup(result, identifier):
    return next(team for team in result["teams"] if team["id"] == identifier)


def _assert_system_metrics(team, systems, findings, risk, health):
    assert team["systems"] == systems
    assert team["findings"] == findings
    assert team["risk_score"] == risk
    assert team["health_score"] == health


def _assert_objective_counts(team, total, met, missed):
    assert team["objectives"] == {"total": total, "met": met, "missed": missed, "unmeasured": 0}


def _assert_team_rollup(result):
    web = _team_rollup(result, "web")
    empty = _team_rollup(result, "empty")
    unassigned = _team_rollup(result, "unassigned")
    _assert_system_metrics(web, 1, 1, 25, 80)
    _assert_objective_counts(web, 2, 1, 1)
    assert empty["systems"] == 0
    assert empty["risk_score"] is None
    _assert_objective_counts(empty, 0, 0, 0)
    _assert_system_metrics(unassigned, 1, 2, 40, 60)
    _assert_objective_counts(unassigned, 2, 0, 2)


def test_team_rollup_counts_systems_and_findings():
    _assert_team_rollup(_run({}))


def test_totals_overdue_is_the_sum_of_systems():
    result = _run({})
    assert result["totals"]["overdue"] == sum(system["overdue"] for system in result["systems"])


def test_only_findings_past_their_deadline_are_overdue():
    result = _run({})
    assert [system["overdue"] for system in result["systems"]] == [1, 0]
    assert result["totals"]["overdue"] == 1
    assert next(team for team in result["teams"] if team["id"] == "web")["overdue"] == 1


def test_each_system_is_measured_against_the_objectives():
    result = _run({})
    objectives = result["systems"][0]["objectives"]
    assert objectives["met"] is False
    assert objectives["results"][0]["actual"] == 1



def test_team_rollups_average_scores_only_from_measured_systems():
    result = _run({})
    web = _team_rollup(result, "web")
    unassigned = _team_rollup(result, "unassigned")
    assert web["measured_systems"] == 1 and web["maintainability_score"] == 4
    assert unassigned["measured_systems"] == 1 and unassigned["maintainability_score"] == 3



def _two_system_team_rollup():
    counts_a = {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}
    counts_b = {"critical": 2, "high": 1, "medium": 0, "low": 0, "info": 0}
    systems = [
        {"id": "a", "severity_counts": counts_a, "total_findings": 1, "metrics_available": True,
         "risk_score": 20, "health": {"overall": {"score": 80}}, "maintainability": {"rating": 4}},
        {"id": "b", "severity_counts": counts_b, "total_findings": 3, "metrics_available": True,
         "risk_score": 40, "health": {"overall": {"score": 60}}, "maintainability": {"rating": 3}},
    ]
    applications = {
        "a": {"id": "a", "repository": "acme/web", "health": {"overall": {"score": 80}}},
        "b": {"id": "b", "repository": "acme/api", "health": {"overall": {"score": 60}}},
    }
    sources = Sources(
        lambda key: applications[key],
        lambda key: [],
        lambda key: {},
        lambda application: application["repository"],
        {"max_critical": 0},
    )
    teams = [{"id": "web", "name": "Web", "business_unit": "Retail", "applications": ["acme/web", "acme/api"]}]
    return add_oversight({"systems": systems, "totals": {}}, sources, teams, TODAY)


def test_team_rollup_averages_and_sums_multiple_systems():
    team = _team_rollup(_two_system_team_rollup(), "web")
    assert team["systems"] == 2 and team["measured_systems"] == 2
    assert team["findings"] == 4
    assert team["severity_counts"]["critical"] == 3 and team["severity_counts"]["high"] == 1
    assert team["risk_score"] == 30 and team["health_score"] == 70
    assert team["maintainability_score"] == 3.5
    assert team["objectives"] == {"total": 2, "met": 0, "missed": 2, "unmeasured": 0}
