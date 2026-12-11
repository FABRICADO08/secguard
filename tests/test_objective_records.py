from datetime import datetime, timedelta, timezone

from backend.config import settings
from backend.portfolio.objective_records import (
    create,
    evaluate_record,
    gate_evaluation,
    retire,
    update,
)
from tests import test_github_auth as auth_tests


def _record(scope="portfolio", application_id=""):
    return {
        "name": "Zero critical findings",
        "description": "Keep the critical finding count at zero.",
        "metric": "max_critical",
        "target": 0,
        "scope": scope,
        "application_id": application_id,
        "owner": "security-team",
        "due_date": "2027-01-31",
    }


def _report(name="acme/api", status="completed", critical=0):
    return {
        "repository": {"name": name},
        "generated_at": "2026-12-11",
        "scan": {"status": status},
        "summary": {"severity_counts": {"critical": critical, "high": 0}},
        "maintainability": {"rating": 4.0},
        "health": {"overall": {"score": 90}},
        "findings": [],
    }


def test_objective_record_lifecycle_keeps_actor_and_bounded_history():
    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    record, problem = create(_record(), set(), "github:ane", now)
    assert problem == ""
    assert record["status"] == "active"
    assert record["history"][0]["action"] == "created"
    assert record["history"][0]["actor"] == "github:ane"

    changed, problem = update(record, {"target": 1, "owner": "platform-security"}, set(), "github:bea", now)
    assert problem == ""
    assert changed["target"] == 1
    assert changed["history"][-1]["action"] == "updated"
    assert changed["history"][-1]["before"]["target"] == 0
    assert changed["history"][-1]["after"]["owner"] == "platform-security"

    retired = retire(changed, "github:ane", now)
    assert retired["status"] == "retired"
    assert retired["history"][-1]["action"] == "retired"


def test_system_objective_requires_a_visible_application():
    record, problem = create(_record("system", "app-1"), set(), "github:ane")
    assert record == {}
    assert "visible" in problem
    record, problem = create(_record("system", "app-1"), {"app-1"}, "github:ane")
    assert problem == "" and record["application_id"] == "app-1"


def test_objective_progress_fails_closed_for_missing_partial_and_stale_scans():
    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    record, problem = create(_record(), set(), "github:ane", now)
    assert not problem
    fresh = {
        "id": "scan-1",
        "status": "completed",
        "scan": {"status": "completed"},
        "updated_at": now.isoformat(),
        "severity_counts": {"critical": 0},
        "maintainability": 4.0,
        "health": {"overall": {"score": 90}},
    }
    assert evaluate_record(record, fresh, now)["status"] == "met"
    assert evaluate_record(record, None, now)["status"] == "unmeasured"
    partial = {**fresh, "status": "partial", "scan": {"status": "partial"}}
    assert evaluate_record(record, partial, now)["status"] == "unmeasured"
    stale = {**fresh, "updated_at": (now - timedelta(days=31)).isoformat()}
    assert evaluate_record(record, stale, now)["status"] == "stale"
    missing_metric = {**fresh, "severity_counts": {}}
    assert evaluate_record(record, missing_metric, now)["status"] == "unmeasured"


def test_objective_gate_fails_closed_and_detects_newly_missed_target():
    now = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
    record, problem = create(_record(), set(), "github:ane", now)
    assert not problem
    base = _report(critical=0)
    head = _report(critical=1)
    payload = {
        "repository": "acme/api",
        "head": head,
        "base": base,
        "generated_at": now.isoformat(),
    }
    result = gate_evaluation([record], payload, now)
    assert result["passed"] is False
    assert result["code"] == "objective_gate_failed"
    assert result["results"][0]["head_actual"] == 1

    stale = gate_evaluation([record], {**payload, "generated_at": (now - timedelta(minutes=10)).isoformat()}, now)
    assert stale["passed"] is False and stale["code"] == "stale_scan"
    old_report = gate_evaluation([record], {**payload, "head": {**head, "generated_at": "2026-12-10"}}, now)
    assert old_report["passed"] is False and old_report["code"] == "stale_scan"
    incomplete = gate_evaluation([record], {**payload, "head": _report(status="partial")}, now)
    assert incomplete["passed"] is False and incomplete["code"] == "incomplete_scan"
    missing_metric = gate_evaluation([record], {**payload, "head": {**head, "summary": {}}}, now)
    assert missing_metric["passed"] is False
    assert "missing" in missing_metric["results"][0]["problems"][0]


def test_objective_record_api_create_edit_retire_and_audit(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    auth_tests.ingest(client, tmp_path, "acme/api")
    monkeypatch.setattr(settings, "API_TOKEN", "token")
    headers = {"X-API-Key": "token"}
    created = client.post("/api/objective-records", json=_record(), headers=headers)
    assert created.status_code == 201
    record = next(item for item in created.get_json()["records"] if item["name"] == "Zero critical findings")
    assert record["history"][0]["actor"] == "api-token"

    edited = client.patch(
        f"/api/objective-records/{record['id']}",
        json={"target": 1, "owner": "platform-security"},
        headers=headers,
    )
    assert edited.status_code == 200
    updated = next(item for item in edited.get_json()["records"] if item["id"] == record["id"])
    assert updated["target"] == 1 and updated["history"][-1]["action"] == "updated"

    retired = client.post(f"/api/objective-records/{record['id']}/retire", headers=headers)
    assert retired.status_code == 200
    final = next(item for item in retired.get_json()["records"] if item["id"] == record["id"])
    assert final["status"] == "retired" and final["history"][-1]["action"] == "retired"


def test_objective_gate_api_requires_authorization_and_returns_machine_decision(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    auth_tests.ingest(client, tmp_path, "acme/api")
    monkeypatch.setattr(settings, "API_TOKEN", "token")
    assert client.post("/api/objective-gates/evaluate", json={}).status_code == 401
    headers = {"X-API-Key": "token"}
    create_response = client.post("/api/objective-records", json=_record(), headers=headers)
    assert create_response.status_code == 201
    now = datetime.now(timezone.utc)
    payload = {
        "repository": "acme/api",
        "head": _report(critical=1),
        "base": _report(critical=0),
        "generated_at": now.isoformat(),
    }
    response = client.post("/api/objective-gates/evaluate", json=payload, headers=headers)
    assert response.status_code == 409
    assert response.get_json()["passed"] is False
    assert response.get_json()["code"] == "objective_gate_failed"
