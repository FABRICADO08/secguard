import json

import pytest

from backend.config import settings
from backend.portfolio.objectives import clean, evaluate, gate, gate_markdown, new_findings
from backend.repository.__main__ import main
from tests import test_github_auth as auth_tests

github = auth_tests.github


def finding(rule="REPO-SEC-001", location="app.py:10", severity="high", title="SQL injection"):
    return {"rule_id": rule, "location": location, "severity": severity, "title": title}


def report(findings=(), rating=4.0, counts=None, score=80):
    return {
        "findings": list(findings),
        "summary": {"severity_counts": counts or {}},
        "maintainability": {"rating": rating},
        "health": {"overall": {"score": score}},
    }


def test_clean_accepts_numbers_and_switches_off_empty_values():
    objectives, problem = clean({"max_critical": "0", "max_high": 3, "min_maintainability": 3.54, "min_health": ""})
    assert problem == ""
    assert objectives == {"max_critical": 0, "max_high": 3, "min_maintainability": 3.5, "min_health": None}


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"unknown": 1},
        {"max_critical": True},
        {"max_critical": "many"},
        {"max_high": 1.5},
        {"max_critical": -1},
        {"min_maintainability": 6},
        {"min_health": 101},
        {"min_health": {"value": 1}},
    ],
)
def test_clean_rejects_invalid_objectives(payload):
    objectives, problem = clean(payload)
    assert objectives == {} and problem


def test_evaluate_reports_met_missed_and_unmeasured():
    objectives = {"max_critical": 0, "max_high": 2, "min_maintainability": 3.5, "min_health": None}
    scan = {"severity_counts": {"critical": 1, "high": 2}, "maintainability": 4.1, "health": {}}
    status = evaluate(objectives, scan)
    assert status["met"] is False
    assert [(result["id"], result["met"]) for result in status["results"]] == [
        ("max_critical", False),
        ("max_high", True),
        ("min_maintainability", True),
    ]
    assert evaluate({"min_maintainability": 3.5}, {"maintainability": None})["met"] is None
    assert evaluate({"max_critical": None}, {})["met"] is None


def test_moved_findings_are_not_new_but_extra_copies_are():
    base = report([finding(location="app.py:10")])
    assert new_findings(report([finding(location="app.py:42")]), base) == []
    added = new_findings(report([finding(location="app.py:42"), finding(location="app.py:90")]), base)
    assert len(added) == 1
    assert new_findings(report([finding(severity="medium", rule="REPO-MNT-001")]), report()) == []


def test_a_replaced_occurrence_of_the_same_rule_is_new():
    def occurrence(snippet, line):
        return {**finding(location=f"app.py:{line}"), "evidence": {"snippet": snippet}}

    base = report([occurrence('cursor.execute("SELECT " + name)', 10)])
    assert new_findings(report([occurrence('cursor.execute("SELECT "  + name)', 30)]), base) == []
    assert len(new_findings(report([occurrence('cursor.execute("DELETE " + key)', 90)]), base)) == 1


def test_mendix_findings_are_skipped_unless_the_base_model_was_analysed():
    head = {**report([finding(rule="MXSEC-001", location="App.mpr")]), "mendix": {"analyzed": True}}
    assert new_findings(head, report()) == []
    assert new_findings(head, {**report(), "mendix": {"analyzed": False, "projects": [{}]}}) == []
    assert len(new_findings(head, {**report(), "mendix": {"analyzed": True}})) == 1


def test_gate_fails_on_new_findings_and_rating_drops():
    result = gate(report([finding()], rating=3.5), report(rating=4.0), {})
    assert not result["passed"]
    assert len(result["problems"]) == 2
    assert gate(report(rating=3.9), report(rating=4.0), {})["passed"]
    assert gate(report([finding()]), report(), {}, severity="none")["passed"]


def test_gate_only_fails_objectives_the_change_newly_misses():
    objectives = {"max_critical": 0, "min_maintainability": 3.5}
    already_missed = report(counts={"critical": 2}, rating=3.0)
    assert gate(already_missed, already_missed, objectives)["passed"]
    result = gate(report(counts={"critical": 1}), report(), objectives, severity="none")
    assert result["problems"] == ["Objective missed: Critical findings at most 0 (now 1)."]


def test_gate_command_exit_code_and_summary(tmp_path, capsys):
    head, base, summary = tmp_path / "head.json", tmp_path / "base.json", tmp_path / "summary.md"
    base.write_text(json.dumps(report()))
    head.write_text(json.dumps(report(rating=4.0)))
    arguments = ["gate", "--report", str(head), "--baseline", str(base), "--summary", str(summary)]
    assert main(arguments) == 0
    head.write_text(json.dumps(report([finding()])))
    assert main([*arguments, "--max-critical", ""]) == 1
    assert "1 new finding(s) at or above high severity." in summary.read_text()
    assert "REPO-SEC-001" in capsys.readouterr().out
    head.write_text(json.dumps(report(counts={"high": 3})))
    assert main([*arguments, "--new-severity", "none", "--max-high", "2"]) == 1


def test_objectives_api_defaults_update_and_validation(client):
    data = client.get("/api/objectives").get_json()
    assert data["objectives"]["max_critical"] == 0 and data["can_edit"] is True
    response = client.put("/api/objectives", json={"min_maintainability": 3.5, "max_critical": 0})
    assert response.status_code == 200
    assert client.get("/api/objectives").get_json()["objectives"]["min_maintainability"] == 3.5
    assert client.put("/api/objectives", json={"min_health": 200}).status_code == 400
    assert client.get("/api/objectives").get_json()["objectives"]["min_health"] is None


def test_only_administrators_change_objectives(client, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "token")
    assert client.get("/api/objectives").status_code == 401
    assert client.put("/api/objectives", json={"max_critical": 5}).status_code == 401
    response = client.put("/api/objectives", json={"max_critical": 5}, headers={"X-API-Key": "token"})
    assert response.status_code == 200


def test_github_admins_change_objectives_and_others_cannot(client, github, monkeypatch):
    monkeypatch.setattr(settings, "API_TOKEN", "token")
    assert client.get("/api/objectives").status_code == 401
    assert client.get("/api/objectives", headers={"X-API-Key": "token"}).get_json()["can_edit"] is True
    auth_tests.sign_in(client)
    assert client.put("/api/objectives", json={"max_critical": 1}).status_code == 200


def test_applications_list_shows_objective_status(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    auth_tests.ingest(client, tmp_path, "acme/api")
    client.put("/api/objectives", json={"max_critical": 0, "min_health": 100})
    data = client.get("/api/repositories").get_json()
    assert data["objectives"]["min_health"] == 100
    status = data["repositories"][0]["latest_scan"]["objectives"]
    assert [result["id"] for result in status["results"]] == ["max_critical", "min_health"]
    assert status["results"][0]["met"] is True


def test_license_policy_gate_is_opt_in_and_deterministic():
    head, base = report(), report()
    head["license_policy"] = {"violations": 2}
    default = gate(head, base, {}, severity="none")
    enforced = gate(head, base, {}, severity="none", fail_on_license_violations=True)
    assert default["passed"] is True
    assert enforced["passed"] is False
    assert enforced["license_policy"] == {"violations": 2, "new_violations": 2, "enforced": True}


def test_gate_cli_can_enforce_license_policy(tmp_path):
    head, base = tmp_path / "head.json", tmp_path / "base.json"
    current = report()
    current["license_policy"] = {"violations": 1}
    head.write_text(json.dumps(current))
    base.write_text(json.dumps(report()))
    assert main(["gate", "--report", str(head), "--baseline", str(base), "--new-severity", "none"]) == 0
    assert main(["gate", "--report", str(head), "--baseline", str(base), "--new-severity", "none", "--fail-on-license-violations"]) == 1


def test_license_policy_gate_does_not_fail_on_unchanged_baseline_violations():
    head, base = report(), report()
    head["license_policy"] = {"violations": 2}
    base["license_policy"] = {"violations": 2}
    result = gate(head, base, {}, severity="none", fail_on_license_violations=True)
    assert result["passed"] is True
    assert result["license_policy"]["new_violations"] == 0



def test_gate_summary_links_new_findings_to_the_scanned_commit():
    item = finding(location="src/app.py:27")
    result = gate(report([item]), report(), {})
    document = {
        "repository": {"name": "acme/service"},
        "scan": {"provenance": {"commit": "a" * 40}},
    }
    summary = gate_markdown(result, document)
    assert f"https://github.com/acme/service/blob/{'a' * 40}/src/app.py#L27" in summary
    assert "| Details |" in summary



def test_gate_classifies_new_existing_resolved_suppressed_and_accepted_risk():
    existing = finding(location="src/existing.py:10")
    resolved = finding(rule="REPO-SEC-002", location="src/resolved.py:20")
    added = {**finding(rule="REPO-SEC-003", location="src/new.py:30"),
             "status": "accepted_risk"}
    head = report([existing, added])
    head["supply_chain"] = {"suppressed_findings": [{"rule_id": "REPO-SUP-001"}]}
    base = report([existing, resolved])
    result = gate(head, base, {})
    assert result["finding_classification"] == {
        "new": 1, "regressed": 0, "existing": 1, "resolved": 1, "suppressed": 1, "accepted_risk": 1
    }
    assert len(result["new_findings"]) == 1
    summary = gate_markdown(result, {"repository": {"name": "acme/service"},
                                     "scan": {"provenance": {"commit": "a" * 40}}})
    assert "new 1, regressed 0, existing 1, resolved 1, suppressed 1, accepted-risk 1" in summary



def test_explicitly_accepted_risk_is_reported_but_does_not_block_gate():
    accepted = {**finding(rule="REPO-SEC-003", location="src/accepted.py:12", severity="critical"),
                "status": "accepted_risk"}
    result = gate(report([accepted]), report(), {})
    assert result["passed"] is True
    assert result["new_findings"] == [accepted]
    assert result["finding_classification"]["accepted_risk"] == 1
    assert result["finding_classification"]["new"] == 1


def test_triage_accepted_risk_is_reported_but_does_not_block_gate():
    accepted = {**finding(rule="REPO-SEC-004", location="src/triaged.py:8"),
                "triage": {"status": "accepted_risk"}}
    result = gate(report([accepted]), report(), {})
    assert result["passed"] is True
    assert result["new_findings"] == [accepted]
    assert result["finding_classification"]["accepted_risk"] == 1


def test_severity_escalation_is_a_regression_even_when_finding_identity_is_unchanged():
    before = finding(severity="high", location="src/service.py:10")
    after = finding(severity="critical", location="src/service.py:90")
    result = gate(report([after]), report([before]), {})
    assert result["passed"] is False
    assert result["new_findings"] == [after]
    assert result["finding_classification"]["regressed"] == 1
    assert result["finding_classification"]["new"] == 0


def test_gate_records_evaluated_policy_and_exact_baseline_provenance():
    head = report([finding()], counts={"high": 1})
    base = report([], counts={})
    head["repository"] = {"name": "acme/portal"}
    base["repository"] = {"name": "acme/portal"}
    head["scan"] = {"status": "completed", "coverage_status": "complete", "provenance": {"commit": "b" * 40}}
    base["scan"] = {"status": "completed", "coverage_status": "complete", "provenance": {"commit": "a" * 40}}

    result = gate(
        head,
        base,
        {"max_critical": 0},
        severity="high",
        max_rating_drop=0.3,
        fail_on_license_violations=True,
    )
    summary = gate_markdown(result, head)

    assert result["baseline"] == {
        "repository": "acme/portal",
        "commit": "a" * 40,
        "scan_status": "completed",
        "coverage_status": "complete",
    }
    assert result["head"]["commit"] == "b" * 40
    assert result["policy"] == {
        "new_severity": "high",
        "max_rating_drop": 0.3,
        "objectives": {"max_critical": 0},
        "fail_on_license_violations": True,
    }
    assert "Baseline: acme/portal@aaaaaaaaaaaa" in summary
    assert "Head: acme/portal@bbbbbbbbbbbb" in summary
    assert "Policy: new severity >= high; max rating drop 0.3 stars" in summary
    assert gate(head, base, {"max_critical": 0}, "high", 0.3, True) == result


def test_gate_summary_records_policy_even_when_no_findings_trigger():
    head = report([], counts={})
    base = report([], counts={})
    result = gate(head, base, {}, severity="critical", max_rating_drop=0.1)
    summary = gate_markdown(result, head)
    assert "Policy: new severity >= critical; max rating drop 0.1 stars" in summary
