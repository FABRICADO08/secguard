from datetime import date

from backend.portfolio.oversight import Sources, add_oversight

TODAY = date(2026, 12, 8)


def _summary():
    counts = {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}
    return {
        "systems": [
            {"id": "a", "severity_counts": dict(counts)},
            {"id": "b", "severity_counts": dict(counts)},
        ],
        "totals": {},
    }


def _finding(identifier):
    detected = "2026-01-01" if identifier == "a" else "2026-12-07"
    return {"id": identifier, "rule_id": "r", "severity": "critical", "title": identifier, "detected_at": detected}


def _run(records):
    apps = {"a": {"id": "a", "repository": "Acme/Web"}, "b": {"id": "b", "repository": "acme/api"}}
    teams = [
        {"id": "web", "name": "Web", "business_unit": "Retail", "applications": ["acme/web"]},
        {"id": "empty", "name": "Empty", "applications": []},
    ]
    sources = Sources(
        lambda key: apps[key],
        lambda key: [_finding(key)],
        lambda key: records,
        lambda application: application["repository"],
        {"max_critical": 0},
    )
    return add_oversight(_summary(), sources, teams, TODAY)


def test_systems_get_their_teams_case_insensitively():
    result = _run({})
    assert result["systems"][0]["teams"] == ["Web"]
    assert result["systems"][1]["teams"] == []


def _team_rollup(result, identifier):
    return next(team for team in result["teams"] if team["id"] == identifier)


def _assert_team_rollup(result):
    web = _team_rollup(result, "web")
    empty = _team_rollup(result, "empty")
    unassigned = _team_rollup(result, "unassigned")
    assert web["systems"] == 1 and web["severity_counts"]["critical"] == 1
    assert empty["systems"] == 0
    assert unassigned["systems"] == 1 and unassigned["severity_counts"]["critical"] == 1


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
