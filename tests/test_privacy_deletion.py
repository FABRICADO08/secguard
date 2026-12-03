import pytest

from backend.privacy.deletion import execute
from backend.portfolio.triage import system_key
from backend.storage import application_names, findings, privacy, scans, teams, triage


@pytest.fixture
def privacy_store(tmp_path, monkeypatch):
    monkeypatch.setattr(privacy, "REGISTER", tmp_path / "privacy" / "register.json")
    return privacy


def _application(application_id="app-privacy-01"):
    return {
        "id": application_id,
        "name": "Customer Portal",
        "platform": "Repository",
        "repository": {"repository": {"name": "acme/portal"}},
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
    }


def _seed(application_id="app-privacy-01"):
    application = _application(application_id)
    scans.save_application(application)
    findings.save_findings(application_id, [{"id": "finding-1", "title": "Test finding"}])
    application_names.set_name("acme/portal", "Customer Portal")
    teams.save([{"id": "team-1", "name": "Platform", "applications": ["acme/portal"]}])
    system = system_key(application)
    triage.update_record(system, "finding-1", lambda previous: ({"status": "accepted_risk"}, ""))
    return application, system


def test_delete_removes_primary_and_derived_data_and_is_idempotent(client, privacy_store):
    application, system = _seed()
    result = execute(application["id"], "privacy-req-0001", "administrator")
    assert result["status"] == "completed"
    assert not scans.application_exists(application["id"])
    assert findings.load_findings(application["id"]) == []
    assert triage.load_system(system) == {}
    assert teams.load()[0]["applications"] == []
    assert application_names.name_for("acme/portal") == ""
    assert privacy_store.latest_event("privacy-req-0001")["event"] == "completed"

    repeated = execute(application["id"], "privacy-req-0001", "administrator")
    assert repeated["status"] == "completed" and repeated["idempotent"] is True


def test_legal_hold_blocks_delete_until_explicit_release(client, privacy_store):
    application, _ = _seed()
    privacy_store.create_hold("hold-privacy-01", application["id"], "Open investigation", "administrator")
    blocked = execute(application["id"], "privacy-req-0002", "administrator")
    assert blocked["status"] == "held"
    assert scans.application_exists(application["id"])

    assert privacy_store.release_hold("hold-privacy-01", "administrator")
    result = execute(application["id"], "privacy-req-0002", "administrator")
    assert result["status"] == "completed"


def test_partial_failure_is_reported_and_retry_completes(client, privacy_store, monkeypatch):
    application, _ = _seed()
    original = teams.remove_application_keys
    monkeypatch.setattr(teams, "remove_application_keys", lambda keys: (_ for _ in ()).throw(OSError("temporary failure")))

    partial = execute(application["id"], "privacy-req-0003", "administrator")
    assert partial["status"] == "partial"
    assert partial["failures"][0]["step"] == "team_assignments"
    assert not scans.application_exists(application["id"])

    monkeypatch.setattr(teams, "remove_application_keys", original)
    completed = execute(application["id"], "privacy-req-0003", "administrator")
    assert completed["status"] == "completed"
    assert teams.load()[0]["applications"] == []


def test_delete_endpoint_requires_stable_request_id_and_reports_status(client, privacy_store):
    application, _ = _seed()
    legacy = client.delete(f"/api/applications/{application['id']}")
    assert legacy.status_code == 200
    assert legacy.get_json()["request_id"].startswith("auto-")

    application, _ = _seed("app-privacy-idempotency")
    response = client.delete(
        f"/api/applications/{application['id']}",
        json={"request_id": "privacy-req-0004"},
        headers={"Idempotency-Key": "privacy-req-0004"},
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "completed"
    from backend.storage import audit
    assert audit.recent(1)[0]["action"] == "application.delete"


def test_legal_hold_api_and_deletion_register_export(client, privacy_store):
    application, _ = _seed()
    held = client.post("/api/privacy/legal-holds", json={
        "hold_id": "hold-privacy-02",
        "application_id": application["id"],
        "reason": "Preserve evidence",
    })
    assert held.status_code == 201
    blocked = client.delete(f"/api/applications/{application['id']}", json={"request_id": "privacy-req-0005"})
    assert blocked.status_code == 409

    released = client.delete("/api/privacy/legal-holds/hold-privacy-02")
    assert released.status_code == 200
    export = client.get("/api/privacy/deletions/export")
    assert export.status_code == 200 and export.get_json()["schema_version"] == 1
    from backend.storage import audit
    actions = {event["action"] for event in audit.recent(20)}
    assert {"privacy.legal_hold.create", "privacy.legal_hold.release", "privacy.deletion_register.export"} <= actions


def test_restore_replay_reapplies_completed_deletion_tombstones(client, privacy_store, tmp_path):
    import json
    from scripts.replay_privacy_deletions import replay

    application, _ = _seed("app-privacy-restore")
    external = tmp_path / "external-register.json"
    external.write_text(json.dumps({
        "events": [{
            "request_id": "privacy-original-restore",
            "application_id": application["id"],
            "event": "completed",
            "actor": "administrator",
            "at": 10,
            "details": {},
        }]
    }))
    result = replay(external)
    assert result["replayed"] == 1 and result["failed"] == 0
    assert not scans.application_exists(application["id"])


def test_corrupt_deletion_register_fails_closed(privacy_store):
    application, _ = _seed("app-privacy-corrupt-register")
    privacy_store.REGISTER.parent.mkdir(parents=True, exist_ok=True)
    privacy_store.REGISTER.write_text("{invalid-json\\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="corrupt"):
        execute(application["id"], "privacy-req-corrupt", "administrator")
    assert scans.application_exists(application["id"])
