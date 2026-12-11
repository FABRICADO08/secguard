from datetime import date, datetime, timedelta, timezone

import pytest

from backend import app as app_module
from backend.portfolio import triage
from backend.storage import scans


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(scans, "APPLICATIONS_DIR", tmp_path / "applications")
    app_module.app.config.update(TESTING=True)
    return app_module.app.test_client()


def _store(application_id, detected="2026-01-01T00:00:00+00:00"):
    scans.save_application(
        {
            "id": application_id,
            "name": "Customer Portal",
            "requested_url": "https://portal.test",
            "platform": "Unknown",
            "status": "analyzed",
        }
    )
    scans.save_json(
        scans.application_directory(application_id) / "findings.json",
        {
            "application_id": application_id,
            "findings": [
                {
                    "id": f"{application_id}-f1",
                    "rule_id": "GEN-TLS-001",
                    "severity": "high",
                    "title": "Weak TLS",
                    "location": "https://portal.test",
                    "detected_at": detected,
                }
            ],
        },
    )



def _persist_lifecycle_scan(application_id, moment, findings=None, evidence=None, status="analyzed"):
    from backend.storage.findings import load_findings, save_findings

    _store(application_id, detected=moment)
    application = scans.load_application(application_id)
    application["updated_at"] = moment
    application["status"] = status
    scans.save_application(application)
    observed = load_findings(application_id) if findings is None else findings
    if evidence is not None:
        observed[0]["evidence"] = evidence
    save_findings(application_id, observed)

def _url(application_id):
    return f"/api/applications/{application_id}/findings/{application_id}-f1/workflow"


def test_new_findings_are_open_with_a_due_date_from_their_severity(client):
    _store("scan-1")

    (finding,) = client.get("/api/applications/scan-1/findings").get_json()["findings"]

    assert finding["workflow"]["status"] == "open"
    assert finding["workflow"]["due_date"] == "2026-01-31"
    assert finding["workflow"]["overdue"] is True


def test_decision_is_audited_and_carries_over_to_the_next_scan(client):
    _store("scan-1")

    response = client.put(
        _url("scan-1"),
        json={"status": "accepted_risk", "reason": "Internal only", "owner": "alice"},
    )

    assert response.status_code == 200
    workflow = response.get_json()["workflow"]
    assert (workflow["status"], workflow["overdue"]) == ("accepted_risk", False)
    (entry,) = workflow["history"]
    assert entry["by"] == "administrator"
    assert entry["changes"]["status"] == {"from": "open", "to": "accepted_risk"}

    _store("scan-2", detected="2026-02-01T00:00:00+00:00")
    findings = client.get("/api/applications/scan-2/findings?status=accepted_risk").get_json()["findings"]
    assert findings[0]["workflow"]["owner"] == "alice"
    assert client.get("/api/applications/scan-2/findings?status=open").get_json()["findings"] == []


@pytest.mark.parametrize(
    "payload",
    [
        {"status": "false_positive"},
        {"status": "closed"},
        {"due_date": "next week"},
        {"owner": "x" * 101},
        {"owner": 3},
        ["status"],
    ],
)
def test_invalid_changes_are_refused(client, payload):
    _store("scan-1")

    response = client.put(_url("scan-1"), json=payload)

    assert response.status_code == 400
    assert response.get_json()["success"] is False


def test_remote_callers_without_the_api_token_cannot_change_the_workflow(client):
    _store("scan-1")

    response = client.put(
        _url("scan-1"), json={"status": "in_progress"}, environ_base={"REMOTE_ADDR": "203.0.113.9"}
    )

    assert response.status_code == 403


def test_github_users_need_push_access_to_triage_repository_findings(client, monkeypatch):
    user = type("User", (), {"login": "bob", "repositories": {"octo/demo": {"can_trigger": False}}})()
    monkeypatch.setattr(app_module.github_auth, "enabled", lambda: True)
    monkeypatch.setattr(app_module.github_auth, "current_user", lambda: user)
    monkeypatch.setattr(app_module.github_auth, "can_view", lambda application: True)
    _store("scan-1")
    record = scans.load_application("scan-1")
    record.update(platform="Repository", repository="octo/demo")
    scans.save_application(record)

    remote = {"REMOTE_ADDR": "203.0.113.9"}
    assert client.put(_url("scan-1"), json={"status": "in_progress"}, environ_base=remote).status_code == 403

    user.repositories["octo/demo"]["can_trigger"] = True
    response = client.put(_url("scan-1"), json={"status": "in_progress"}, environ_base=remote)
    assert response.get_json()["workflow"]["history"][0]["by"] == "bob"


def test_signed_in_users_need_the_api_token_for_non_repository_findings(client, monkeypatch):
    user = type("User", (), {"login": "bob", "repositories": {}})()
    monkeypatch.setattr(app_module.github_auth, "enabled", lambda: True)
    monkeypatch.setattr(app_module.github_auth, "current_user", lambda: user)
    monkeypatch.setattr(app_module.github_auth, "can_view", lambda application: True)
    _store("scan-1")

    response = client.put(
        _url("scan-1"), json={"status": "in_progress"}, environ_base={"REMOTE_ADDR": "203.0.113.9"}
    )

    assert response.status_code == 403


def test_repository_decisions_follow_the_repository_not_the_display_name():
    first = {"platform": "Repository", "repository": "Octo/Demo", "name": "Portal"}
    renamed = {"platform": "Repository", "repository": "octo/demo", "name": "Customer Portal"}

    assert triage.system_key(first) == triage.system_key(renamed) == "github:octo/demo"


def test_unchanged_values_add_no_audit_entry():
    update, problem = triage.clean_update({"owner": ""}, {})
    record = triage.apply_update({}, update, "alice", datetime(2026, 1, 1, tzinfo=timezone.utc))
    earlier = {"owner": "alice", "updated_by": "alice", "history": [{"by": "alice"}]}
    resaved = triage.apply_update(earlier, triage.clean_update({}, earlier)[0], "bob")

    assert problem == ""
    assert record == {}
    assert resaved == earlier
    assert triage.workflow({"severity": "info"}, record, date(2026, 1, 1))["due_date"] == ""


def test_accepted_risk_gets_a_bounded_review_date_and_reports_expiry():
    update, problem = triage.clean_update(
        {"status": "accepted_risk", "reason": "Compensating controls are in place"},
        {},
    )
    assert problem == ""
    assert update["review_date"]
    assert (date.fromisoformat(update["review_date"]) - date.today()).days in range(89, 91)

    record = triage.apply_update({}, update, "alice", datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert triage.workflow({}, record, date(2026, 1, 2))["review_overdue"] is False
    assert triage.workflow({}, record, date.fromisoformat(update["review_date"]) + timedelta(days=1))["review_overdue"] is True


def test_accepted_risk_can_use_an_explicit_review_date_and_requires_reason():
    missing_reason, problem = triage.clean_update(
        {"status": "accepted_risk", "review_date": "2027-01-31"}, {}
    )
    assert missing_reason == {}
    assert "reason" in problem

    update, problem = triage.clean_update(
        {"status": "accepted_risk", "reason": "Risk accepted", "review_date": "2027-01-31"}, {}
    )
    assert problem == ""
    assert update["review_date"] == "2027-01-31"

    invalid, problem = triage.clean_update(
        {"status": "accepted_risk", "reason": "Risk accepted", "review_date": "next month"}, {}
    )
    assert invalid == {}
    assert "review_date" in problem


def test_scan_lifecycle_tracks_first_seen_persistence_and_evidence_changes(client):
    from backend.storage import triage as triage_store

    _persist_lifecycle_scan("scan-1", "2026-01-01T00:00:00+00:00")
    _persist_lifecycle_scan(
        "scan-2",
        "2026-01-02T00:00:00+00:00",
        evidence={"observed_header": "changed"},
    )

    record = triage_store.load_system("https://portal.test")[
        "GEN-TLS-001|https://portal.test|Weak TLS"
    ]
    assert record["lifecycle_status"] == "persistent"
    assert record["first_seen"] == "2026-01-01T00:00:00+00:00"
    assert record["last_seen"] == "2026-01-02T00:00:00+00:00"
    assert record["scan_count"] == 2
    assert any(event["event"] == "evidence_changed" for event in record["lifecycle_history"])


def test_scan_lifecycle_tracks_resolution_and_regression(client):
    from backend.storage import triage as triage_store

    _persist_lifecycle_scan("scan-1", "2026-01-01T00:00:00+00:00")
    _persist_lifecycle_scan("scan-2", "2026-01-02T00:00:00+00:00", findings=[])

    record = triage_store.load_system("https://portal.test")[
        "GEN-TLS-001|https://portal.test|Weak TLS"
    ]
    assert record["lifecycle_status"] == "resolved"
    assert record["resolved_at"] == "2026-01-02T00:00:00+00:00"

    _persist_lifecycle_scan("scan-3", "2026-01-03T00:00:00+00:00")
    record = triage_store.load_system("https://portal.test")[
        "GEN-TLS-001|https://portal.test|Weak TLS"
    ]
    assert record["lifecycle_status"] == "regressed"
    assert record["first_seen"] == "2026-01-01T00:00:00+00:00"
    assert record["last_seen"] == "2026-01-03T00:00:00+00:00"

def test_finding_identity_is_stable_for_equivalent_observations_and_separates_other_rules():
    from backend.portfolio.summary import finding_key

    original = {
        "rule_id": "GEN-TLS-001",
        "title": "Weak TLS",
        "location": "https://portal.test",
    }
    repeated = {**original, "id": "new-scan-uuid", "detected_at": "2026-12-07T00:00:00+00:00"}
    unrelated = {**original, "rule_id": "GEN-SEC-099"}

    assert finding_key(original) == finding_key(repeated)
    assert finding_key(original) != finding_key(unrelated)


def test_legacy_triage_and_ticket_data_are_extended_without_being_lost(client):
    from backend.storage.findings import load_findings, save_findings
    from backend.storage import triage as triage_store

    _store("legacy-scan")
    system = "https://portal.test"
    key = "GEN-TLS-001|https://portal.test|Weak TLS"
    triage_store.update_record(
        system,
        key,
        lambda previous: ({
            **previous,
            "status": "accepted_risk",
            "reason": "Legacy approved exception",
            "updated_at": "2026-12-01T00:00:00+00:00",
            "ticket": {"provider": "github", "id": "octo/demo#42", "url": "https://github.com/octo/demo/issues/42"},
        }, ""),
    )
    application = scans.load_application("legacy-scan")
    application["updated_at"] = "2026-12-02T00:00:00+00:00"
    scans.save_application(application)
    save_findings("legacy-scan", load_findings("legacy-scan"))

    record = triage_store.load_system(system)[key]
    assert record["status"] == "accepted_risk"
    assert record["reason"] == "Legacy approved exception"
    assert record["ticket"]["id"] == "octo/demo#42"
    assert record["first_seen"]
    assert record["last_seen"] == "2026-12-02T00:00:00+00:00"
    assert triage.workflow({}, record, date(2026, 12, 2))["review_date"] == "2027-03-01"



def test_partial_scan_does_not_resolve_missing_findings_or_replace_complete_baseline(client):
    from backend.storage import triage as triage_store

    _persist_lifecycle_scan("complete-1", "2026-01-01T00:00:00+00:00")
    _persist_lifecycle_scan(
        "partial-2",
        "2026-01-02T00:00:00+00:00",
        findings=[],
        status="partial",
    )

    key = "GEN-TLS-001|https://portal.test|Weak TLS"
    record = triage_store.load_system("https://portal.test")[key]
    assert record["lifecycle_status"] == "new"
    assert "resolved_at" not in record

    _persist_lifecycle_scan(
        "complete-3",
        "2026-01-03T00:00:00+00:00",
        findings=[],
        status="analyzed",
    )
    record = triage_store.load_system("https://portal.test")[key]
    assert record["lifecycle_status"] == "resolved"
    assert record["resolved_at"] == "2026-01-03T00:00:00+00:00"
