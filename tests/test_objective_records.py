from datetime import datetime, timedelta, timezone

from backend.config import settings
from backend import route_objectives
from backend.portfolio.objective_records import (
    create,
    evaluate_record,
    gate_evaluation,
    retire,
    update,
)
from tests import test_github_auth as auth_tests

github = auth_tests.github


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


def _gate_context(now):
    record, problem = create(_record(), set(), "github:ane", now)
    assert not problem
    payload = {
        "repository": "acme/api",
        "head": _report(critical=1),
        "base": _report(critical=0),
        "generated_at": now.isoformat(),
    }
    return record, payload


def _api_headers(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    auth_tests.ingest(client, tmp_path, "acme/api")
    monkeypatch.setattr(settings, "API_TOKEN", "token")
    return {"X-API-Key": "token"}


def _create_api_record(client, headers):
    response = client.post("/api/objective-records", json=_record(), headers=headers)
    assert response.status_code == 201
    return next(item for item in response.get_json()["records"] if item["name"] == "Zero critical findings")


def test_objective_record_creation_is_audited():
    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    record, problem = create(_record(), set(), "github:ane", now)
    assert not problem
    assert record["status"] == "active"
    assert record["history"][0]["action"] == "created"
    assert record["history"][0]["actor"] == "github:ane"


def test_objective_record_updates_keep_before_and_after_values():
    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    record, _ = create(_record(), set(), "github:ane", now)
    changed, problem = update(record, {"target": 1, "owner": "platform-security"}, set(), "github:bea", now)
    assert not problem
    assert changed["target"] == 1
    assert changed["history"][-1]["action"] == "updated"
    assert changed["history"][-1]["before"]["target"] == 0
    assert changed["history"][-1]["after"]["owner"] == "platform-security"


def test_objective_record_retirement_preserves_history():
    now = datetime(2026, 12, 11, tzinfo=timezone.utc)
    record, _ = create(_record(), set(), "github:ane", now)
    retired = retire(record, "github:ane", now)
    assert retired["status"] == "retired"
    assert retired["history"][-1]["action"] == "retired"


def test_system_objective_requires_a_visible_application():
    record, problem = create(_record("system", "app-1"), set(), "github:ane")
    assert record == {}
    assert "visible" in problem
    record, problem = create(_record("system", "app-1"), {"app-1"}, "github:ane")
    assert not problem and record["application_id"] == "app-1"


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
    assert evaluate_record(record, {**fresh, "severity_counts": {}}, now)["status"] == "unmeasured"


def test_objective_gate_detects_a_newly_missed_target():
    now = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
    record, payload = _gate_context(now)
    result = gate_evaluation([record], payload, now)
    assert result["passed"] is False
    assert result["code"] == "objective_gate_failed"
    assert result["results"][0]["head_actual"] == 1


def test_objective_gate_applies_system_objective_by_stable_system_key():
    now = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
    record, payload = _gate_context(now)
    record.update(scope="system", application_id="scan-id", system_key="repository:acme/api")
    payload["application_key"] = "repository:acme/api"
    result = gate_evaluation([record], payload, now)
    assert result["passed"] is False
    assert result["results"][0]["scope"] == "system"


def test_objective_gate_rejects_a_stale_evaluation_timestamp():
    now = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
    record, payload = _gate_context(now)
    stale = {**payload, "generated_at": (now - timedelta(minutes=10)).isoformat()}
    result = gate_evaluation([record], stale, now)
    assert result["passed"] is False and result["code"] == "stale_scan"


def test_objective_gate_rejects_reports_from_an_older_day():
    now = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
    record, payload = _gate_context(now)
    stale = {**payload, "head": {**payload["head"], "generated_at": "2026-12-10"}}
    result = gate_evaluation([record], stale, now)
    assert result["passed"] is False and result["code"] == "stale_scan"


def test_objective_gate_rejects_partial_reports():
    now = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
    record, payload = _gate_context(now)
    incomplete = {**payload, "head": _report(status="partial")}
    result = gate_evaluation([record], incomplete, now)
    assert result["passed"] is False and result["code"] == "incomplete_scan"


def test_objective_gate_rejects_missing_metric_evidence():
    now = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
    record, payload = _gate_context(now)
    missing = {**payload, "head": {**payload["head"], "summary": {}}}
    result = gate_evaluation([record], missing, now)
    assert result["passed"] is False
    assert "missing" in result["results"][0]["problems"][0]


def test_signed_in_github_user_can_manage_objective_records(client, github, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "client")
    auth_tests.ingest(client, tmp_path, "acme/api")
    auth_tests.sign_in(client)
    response = client.post("/api/objective-records", json=_record())
    assert response.status_code == 201
    record = next(item for item in response.get_json()["records"] if item["name"] == "Zero critical findings")
    assert record["history"][0]["actor"].startswith("github:")


def test_objective_record_api_create_and_audit(client, tmp_path, monkeypatch):
    headers = _api_headers(client, tmp_path, monkeypatch)
    record = _create_api_record(client, headers)
    assert record["history"][0]["actor"] == "api-token"


def test_objective_record_api_update_keeps_audit_history(client, tmp_path, monkeypatch):
    headers = _api_headers(client, tmp_path, monkeypatch)
    record = _create_api_record(client, headers)
    response = client.patch(
        f"/api/objective-records/{record['id']}",
        json={"target": 1, "owner": "platform-security"},
        headers=headers,
    )
    assert response.status_code == 200
    updated = next(item for item in response.get_json()["records"] if item["id"] == record["id"])
    assert updated["target"] == 1
    assert updated["history"][-1]["action"] == "updated"


def _create_system_objective_for_api_test(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    application_id = auth_tests.ingest(client, tmp_path, "acme/api")
    monkeypatch.setattr(settings, "API_TOKEN", "token")
    headers = {"X-API-Key": "token"}
    created = client.post(
        "/api/objective-records",
        json=_record("system", application_id),
        headers=headers,
    )
    assert created.status_code == 201
    record = next(item for item in created.get_json()["records"] if item["scope"] == "system")
    return application_id, headers, record


def test_partial_system_objective_update_preserves_stable_system_identity(client, tmp_path, monkeypatch):
    application_id, headers, record = _create_system_objective_for_api_test(client, tmp_path, monkeypatch)
    response = client.patch(
        f"/api/objective-records/{record['id']}",
        json={"target": 1, "owner": "platform-security"},
        headers=headers,
    )
    assert response.status_code == 200
    updated = next(item for item in response.get_json()["records"] if item["id"] == record["id"])
    assert updated["system_key"] == "repository:acme/api"
    assert updated["application_id"] == application_id
    assert updated["target"] == 1
    assert updated["owner"] == "platform-security"


def test_objective_record_api_retire_keeps_audit_history(client, tmp_path, monkeypatch):
    headers = _api_headers(client, tmp_path, monkeypatch)
    record = _create_api_record(client, headers)
    response = client.post(f"/api/objective-records/{record['id']}/retire", headers=headers)
    assert response.status_code == 200
    retired = next(item for item in response.get_json()["records"] if item["id"] == record["id"])
    assert retired["status"] == "retired"
    assert retired["history"][-1]["action"] == "retired"


def test_system_objective_survives_new_scan_and_exposes_history(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    first_id = auth_tests.ingest(client, tmp_path, "acme/api")
    monkeypatch.setattr(settings, "API_TOKEN", "token")
    headers = {"X-API-Key": "token"}
    system_record = _record("system", first_id)
    created = client.post("/api/objective-records", json=system_record, headers=headers)
    assert created.status_code == 201

    monkeypatch.setattr(settings, "API_TOKEN", "")
    second_id = auth_tests.ingest(client, tmp_path, "acme/api")
    monkeypatch.setattr(settings, "API_TOKEN", "token")
    response = client.get("/api/objective-records", headers=headers)
    record = next(item for item in response.get_json()["records"] if item["scope"] == "system")
    assert second_id == first_id  # repository identity remains stable across scans
    assert record["application_id"] == second_id
    assert record["system_key"] == "repository:acme/api"
    assert len(record["progress"]["history"]) == 2


def test_objective_gate_api_requires_authorization_and_returns_machine_decision(client, tmp_path, monkeypatch):
    headers = _api_headers(client, tmp_path, monkeypatch)
    assert client.post("/api/objective-gates/evaluate", json={}).status_code == 401
    _create_api_record(client, headers)
    now = datetime.now(timezone.utc)
    payload = {
        "repository": "acme/api",
        "head": {**_report(critical=1), "generated_at": now.isoformat()},
        "base": {**_report(critical=0), "generated_at": now.isoformat()},
        "generated_at": now.isoformat(),
    }
    response = client.post("/api/objective-gates/evaluate", json=payload, headers=headers)
    assert response.status_code == 409
    assert response.get_json()["passed"] is False
    assert response.get_json()["code"] == "objective_gate_failed"


def test_objective_gate_rejects_missing_reports_as_client_error(client, tmp_path, monkeypatch):
    headers = _api_headers(client, tmp_path, monkeypatch)
    response = client.post("/api/objective-gates/evaluate", json={}, headers=headers)
    assert response.status_code == 400
    assert response.get_json()["success"] is False
    assert "Head and base reports" in response.get_json()["error"]


def test_objective_gate_rejects_unregistered_repository_without_passing(client, tmp_path, monkeypatch):
    headers = _api_headers(client, tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    payload = {
        "repository": "ghost/api",
        "head": {**_report(name="ghost/api"), "generated_at": now.isoformat()},
        "base": {**_report(name="ghost/api"), "generated_at": now.isoformat()},
        "generated_at": now.isoformat(),
    }
    response = client.post("/api/objective-gates/evaluate", json=payload, headers=headers)
    assert response.status_code == 409
    assert response.get_json()["passed"] is False
    assert response.get_json()["code"] == "repository_not_registered"
    assert "complete a scan" in response.get_json()["reason"]


def test_objective_gate_authorization_backend_failure_returns_safe_json(client, monkeypatch):
    def unavailable(scope):
        raise RuntimeError("private authorization detail")

    monkeypatch.setattr(route_objectives, "request_is_authorized", unavailable)
    response = client.post("/api/objective-gates/evaluate", json={})
    assert response.status_code == 503
    assert response.get_json()["code"] == "objective_gate_authorization_failed"
    assert "private authorization detail" not in response.get_data(as_text=True)


def test_objective_gate_repository_lookup_failure_returns_safe_json(client, tmp_path, monkeypatch):
    headers = _api_headers(client, tmp_path, monkeypatch)

    def unavailable():
        raise RuntimeError("private storage detail")

    monkeypatch.setattr(route_objectives, "latest_repository_scans", unavailable)
    now = datetime.now(timezone.utc)
    payload = {
        "repository": "acme/api",
        "head": _report(critical=1),
        "base": _report(critical=0),
        "generated_at": now.isoformat(),
    }
    response = client.post("/api/objective-gates/evaluate", json=payload, headers=headers)
    assert response.status_code == 500
    assert response.get_json()["code"] == "objective_gate_repository_lookup_failed"
    assert "private storage detail" not in response.get_data(as_text=True)



def test_unregistered_objective_gate_evaluation_failure_returns_safe_json(client, tmp_path, monkeypatch):
    headers = _api_headers(client, tmp_path, monkeypatch)

    def unavailable(records, payload):
        raise RuntimeError("private gate evaluation detail")

    monkeypatch.setattr(route_objectives, "latest_repository_scans", lambda: {})
    monkeypatch.setattr(route_objectives, "gate_evaluation", unavailable)
    now = datetime.now(timezone.utc)
    payload = {
        "repository": "ghost/api",
        "head": {**_report(name="ghost/api"), "generated_at": now.isoformat()},
        "base": {**_report(name="ghost/api"), "generated_at": now.isoformat()},
        "generated_at": now.isoformat(),
    }
    response = client.post("/api/objective-gates/evaluate", json=payload, headers=headers)
    assert response.status_code == 500
    assert response.get_json()["code"] == "objective_gate_evaluation_failed"
    assert "private gate evaluation detail" not in response.get_data(as_text=True)


def test_objective_gate_api_rejects_missing_head_and_base_as_json_400(client, tmp_path, monkeypatch):
    headers = _api_headers(client, tmp_path, monkeypatch)
    response = client.post("/api/objective-gates/evaluate", json={}, headers=headers)
    assert response.status_code == 400
    assert response.is_json
    assert response.get_json()["error"] == "Head and base reports must be JSON objects."
