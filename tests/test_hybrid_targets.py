import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.config import settings
from backend.model.application import Application
from backend.portfolio.scan_targets import link_repository_scan


def _api_headers(token="admin-token"):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def hybrid_client(client, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    monkeypatch.setattr(settings, "GITHUB_CLIENT_SECRET", "")
    monkeypatch.setattr(settings, "API_TOKEN", "admin-token")
    return client


def _create_hybrid(client, name="Customer Platform"):
    response = client.post(
        "/api/hybrid-applications",
        json={"name": name},
        headers=_api_headers(),
    )
    assert response.status_code == 201, response.get_json()
    return response.get_json()["application"]["id"]


def _add_target(client, application_id, target_type, source):
    return client.post(
        f"/api/applications/{application_id}/targets",
        json={"type": target_type, "source": source},
        headers=_api_headers(),
    )


def test_create_hybrid_application_and_manage_url_targets(hybrid_client, monkeypatch):
    from backend import route_hybrid

    monkeypatch.setattr(route_hybrid, "assert_target_allowed", lambda _url: None)
    application_id = _create_hybrid(hybrid_client)

    added = _add_target(hybrid_client, application_id, "url", "https://portal.example.test")
    assert added.status_code == 201, added.get_json()
    target = added.get_json()["target"]
    assert target["schedule"] == "daily"

    paused = hybrid_client.patch(
        f"/api/applications/{application_id}/targets/{target['id']}",
        json={"enabled": False, "label": "Portal production"},
        headers=_api_headers(),
    )
    assert paused.status_code == 200
    assert paused.get_json()["target"]["enabled"] is False
    assert paused.get_json()["summary"]["status"] == "paused"

    removed = hybrid_client.delete(
        f"/api/applications/{application_id}/targets/{target['id']}",
        headers=_api_headers(),
    )
    assert removed.status_code == 200
    assert removed.get_json()["targets"] == []
    assert removed.get_json()["summary"]["status"] == "pending"


def _scan_mendix_model_target(client):
    model_path = Path(__file__).resolve().parent / "fixtures" / "mendix_model.json"
    model = json.loads(model_path.read_text(encoding="utf-8"))
    application_id = _create_hybrid(client)
    added = _add_target(client, application_id, "mendix", "CustomerApp.mpr")
    assert added.status_code == 201, added.get_json()
    target = added.get_json()["target"]
    response = client.post(
        f"/api/applications/{application_id}/targets/{target['id']}/scan",
        json={"name": "CustomerApp.mpr.json", "model": model},
        headers=_api_headers(),
    )
    assert response.status_code == 200, response.get_json()
    return application_id, target, response.get_json()["result"]


def test_hybrid_model_target_scan_creates_child_with_low_code_health(hybrid_client):
    from backend.storage.scans import load_application

    parent_id, target, result = _scan_mendix_model_target(hybrid_client)
    child = load_application(result["application_id"])

    assert result["target_status"] in {"completed", "partial"}
    assert child["platform"] == "Mendix"
    assert child["target_context"]["parent_application_id"] == parent_id
    assert child["target_context"]["target_id"] == target["id"]
    assert child["health"]["low_code"]["platform"] == "Mendix"


def test_hybrid_model_target_findings_remain_in_a_separate_scan(hybrid_client):
    from backend.storage.findings import load_findings
    from backend.storage.scans import load_application

    parent_id, target, result = _scan_mendix_model_target(hybrid_client)
    child = load_application(result["application_id"])

    assert load_findings(result["application_id"]) == child["security"]["findings"]
    parent = load_application(parent_id)
    stored = next(item for item in parent["scan_targets"] if item["id"] == target["id"])
    assert stored["last_scan"]["application_id"] == result["application_id"]


def test_hybrid_model_target_scan_history_is_preserved(hybrid_client):
    from backend.storage.scans import load_application

    parent_id, target, result = _scan_mendix_model_target(hybrid_client)
    parent = load_application(parent_id)
    stored = next(item for item in parent["scan_targets"] if item["id"] == target["id"])

    assert stored["history"]
    assert stored["history"][-1]["application_id"] == result["application_id"]

def test_scan_all_keeps_successful_targets_when_another_target_fails(
    hybrid_client, monkeypatch
):
    from backend import route_hybrid

    monkeypatch.setattr(route_hybrid, "assert_target_allowed", lambda _url: None)
    monkeypatch.setattr(
        route_hybrid,
        "_run_url_target",
        lambda _parent, target, _compatibility: {
            "status": "completed",
            "application_id": "url-child-1",
            "provenance": {"url": target["source"]},
        },
    )
    application_id = _create_hybrid(hybrid_client)
    url = _add_target(hybrid_client, application_id, "url", "https://portal.example.test").get_json()["target"]
    model = _add_target(hybrid_client, application_id, "mendix", "CustomerApp.mpr").get_json()["target"]

    response = hybrid_client.post(
        f"/api/applications/{application_id}/targets/scan",
        json={"models": {}},
        headers=_api_headers(),
    )

    payload = response.get_json()
    assert response.status_code == 200
    assert payload["success"] is False
    results = {item["target_id"]: item for item in payload["results"]}
    assert results[url["id"]]["target_status"] == "completed"
    assert results[url["id"]]["application_id"] == "url-child-1"
    assert results[model["id"]]["target_status"] == "failed"
    assert payload["summary"]["status"] == "partial"


def test_repository_target_requires_existing_registration_and_dispatches_trusted_workflow(
    hybrid_client, monkeypatch
):
    from backend import route_hybrid

    user = SimpleNamespace(
        login="ane",
        repositories={
            "acme/portal": {
                "name": "Acme/Portal",
                "can_trigger": True,
                "html_url": "https://github.com/Acme/Portal",
                "default_branch": "main",
            }
        },
    )
    monkeypatch.setattr(route_hybrid.github_auth, "current_user", lambda: user)
    monkeypatch.setattr(route_hybrid.github_oidc, "repository_is_trusted", lambda _name: True)

    class Response:
        status_code = 204

    monkeypatch.setattr(route_hybrid.github_auth, "dispatch_workflow", lambda *_args: Response())
    application_id = _create_hybrid(hybrid_client)
    added = _add_target(hybrid_client, application_id, "repository", "https://github.com/Acme/Portal.git")
    assert added.status_code == 201, added.get_json()
    target = added.get_json()["target"]

    response = hybrid_client.post(
        f"/api/applications/{application_id}/targets/{target['id']}/scan",
        json={},
        headers=_api_headers(),
    )

    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["target_status"] == "running"
    assert result["actions_url"].endswith("/actions/workflows/secguard.yml")


def test_repository_upload_is_linked_back_to_hybrid_target_without_merging_findings(
    hybrid_client, monkeypatch
):
    from backend import route_hybrid
    from backend.storage.scans import load_application, save_application

    user = SimpleNamespace(
        login="ane",
        repositories={"acme/portal": {"name": "Acme/Portal", "can_trigger": True}},
    )
    monkeypatch.setattr(route_hybrid.github_auth, "current_user", lambda: user)
    monkeypatch.setattr(route_hybrid.github_oidc, "repository_is_trusted", lambda _name: True)
    application_id = _create_hybrid(hybrid_client)
    added = _add_target(hybrid_client, application_id, "repository", "Acme/Portal")
    target = added.get_json()["target"]

    child = Application.create(
        requested_url="repository://Acme/Portal",
        final_url="repository://Acme/Portal",
        name="Portal",
    )
    child.set_platform("Repository")
    child.repository = {
        "repository": {"name": "Acme/Portal"},
        "scan": {"commit": "abc123", "ref": "main"},
    }
    child.security = {"findings": [{"id": "repo-finding-1"}]}
    save_application(child.to_dict())

    linked = link_repository_scan(
        "Acme/Portal",
        child.id,
        {"repository": "Acme/Portal", "commit": "abc123", "ref": "main"},
    )

    assert linked == 1
    parent = load_application(application_id)
    stored = next(item for item in parent["scan_targets"] if item["id"] == target["id"])
    assert stored["status"] == "completed"
    assert stored["last_scan"]["application_id"] == child.id
    assert stored["last_scan"]["provenance"]["commit"] == "abc123"
    assert load_application(child.id)["security"]["findings"] == [{"id": "repo-finding-1"}]


def test_daily_schedule_only_runs_enabled_url_targets_and_requires_admin_token(
    hybrid_client, monkeypatch
):
    from backend import route_hybrid

    monkeypatch.setattr(route_hybrid, "assert_target_allowed", lambda _url: None)
    calls = []
    monkeypatch.setattr(
        route_hybrid,
        "_run_url_target",
        lambda _parent, target, _compatibility: (
            calls.append(target["id"])
            or {"status": "completed", "application_id": "scheduled-child"}
        ),
    )
    application_id = _create_hybrid(hybrid_client)
    target = _add_target(hybrid_client, application_id, "url", "https://daily.example.test").get_json()["target"]
    paused = _add_target(hybrid_client, application_id, "mendix", "CustomerApp.mpr").get_json()["target"]
    hybrid_client.patch(
        f"/api/applications/{application_id}/targets/{paused['id']}",
        json={"enabled": False},
        headers=_api_headers(),
    )

    denied = hybrid_client.post("/api/scan-targets/scheduled", headers={"Authorization": "Bearer wrong"})
    assert denied.status_code == 401

    run = hybrid_client.post("/api/scan-targets/scheduled", headers=_api_headers())
    assert run.status_code == 200, run.get_json()
    assert calls == [target["id"]]
    assert run.get_json()["scheduled"] == 1


def test_legacy_application_scan_targets_can_be_added_without_changing_its_id(
    hybrid_client, monkeypatch
):
    from backend import route_hybrid
    from backend.storage.scans import load_application, save_application

    monkeypatch.setattr(route_hybrid, "assert_target_allowed", lambda _url: None)
    legacy = Application.create(
        requested_url="https://legacy.example.test",
        final_url="https://legacy.example.test",
        name="Legacy website",
    )
    legacy.set_platform("Generic")
    save_application(legacy.to_dict())

    added = _add_target(hybrid_client, legacy.id, "url", "https://other.example.test")
    assert added.status_code == 201, added.get_json()
    stored = load_application(legacy.id)
    assert stored["id"] == legacy.id
    assert len(stored["scan_targets"]) == 2
    assert stored["scan_targets"][0]["type"] == "url"


def test_removing_last_legacy_target_does_not_resurrect_it(
    hybrid_client,
):
    from backend.storage.scans import load_application, save_application

    legacy = Application.create(
        requested_url="https://legacy.example.test",
        final_url="https://legacy.example.test",
        name="Legacy website",
    )
    legacy.set_platform("Generic")
    save_application(legacy.to_dict())

    listed = hybrid_client.get(
        f"/api/applications/{legacy.id}/targets",
        headers=_api_headers(),
    )
    assert listed.status_code == 200
    targets = listed.get_json()["targets"]
    assert len(targets) == 1
    target_id = targets[0]["id"]

    removed = hybrid_client.delete(
        f"/api/applications/{legacy.id}/targets/{target_id}",
        headers=_api_headers(),
    )
    assert removed.status_code == 200
    assert removed.get_json()["targets"] == []

    reloaded = hybrid_client.get(
        f"/api/applications/{legacy.id}/targets",
        headers=_api_headers(),
    )
    assert reloaded.status_code == 200
    assert reloaded.get_json()["targets"] == []
    assert load_application(legacy.id)["scan_targets"] == []


def _correlated_child_scan(index):
    from backend.model.application import Application
    from backend.storage.findings import save_findings
    from backend.storage.scans import save_application

    child = Application.create(
        requested_url=f"scan://child-{index}",
        final_url=f"scan://child-{index}",
        name=f"Child scan {index}",
    )
    child.set_platform("Repository")
    save_application(child.to_dict())
    save_findings(child.id, [{
        "id": f"finding-{index}",
        "rule_id": "REPO-VULN-001",
        "severity": "high",
        "title": "Affected requests component",
        "location": "requirements.txt",
        "platform": "Repository",
        "evidence": {
            "cve_id": "CVE-2026-1234",
            "ecosystem": "pypi",
            "package_name": "requests",
        },
    }])
    return child.id


def _link_correlated_target(target, child_id):
    from backend.portfolio.scan_targets import record_target_result

    record_target_result(
        target,
        "completed",
        application_id=child_id,
        provenance={"target_id": target["id"]},
    )


def _new_correlation_targets(client, application_id):
    url = _add_target(
        client, application_id, "url", "https://portal.example.test"
    ).get_json()["target"]
    model = _add_target(
        client, application_id, "outsystems", "CustomerPortal.json"
    ).get_json()["target"]
    return [url, model]


def _link_correlation_children(targets):
    child_ids = [_correlated_child_scan(0), _correlated_child_scan(1)]
    _link_correlated_target(targets[0], child_ids[0])
    _link_correlated_target(targets[1], child_ids[1])
    return child_ids


def _save_correlation_targets(application_id, targets):
    from backend.storage.scans import load_application, save_application

    parent = load_application(application_id)
    parent["scan_targets"] = targets
    save_application(parent)


def _assert_candidate_status(candidate):
    assert candidate["status"] == "candidate_not_deduplicated"


def _assert_candidate_target_types(members):
    assert {item["target_type"] for item in members} == {"url", "outsystems"}


def _assert_candidate_target_ids(members, targets):
    assert {item["target_id"] for item in members} == {
        item["id"] for item in targets
    }


def _assert_candidate_child_ids(members, child_ids):
    assert {item["application_id"] for item in members} == set(child_ids)


def _assert_child_findings_are_independent(child_ids):
    from backend.storage.findings import load_findings

    for child_id in child_ids:
        assert len(load_findings(child_id)) == 1


def _assert_correlation_candidate(payload, targets, child_ids):
    assert payload["candidate_count"] == 1
    assert payload["correlation_policy"].startswith("Exact advisory ID")
    candidate = payload["candidates"][0]
    members = candidate["members"]
    _assert_candidate_status(candidate)
    _assert_candidate_target_types(members)
    _assert_candidate_target_ids(members, targets)
    _assert_candidate_child_ids(members, child_ids)
    _assert_child_findings_are_independent(child_ids)


def _prepare_hybrid_correlation_case(client, monkeypatch):
    from backend import route_hybrid

    monkeypatch.setattr(route_hybrid.github_auth, "current_user", lambda: None)
    monkeypatch.setattr(route_hybrid, "assert_target_allowed", lambda _url: None)
    application_id = _create_hybrid(client, "Shared Service")
    targets = _new_correlation_targets(client, application_id)
    child_ids = _link_correlation_children(targets)
    _save_correlation_targets(application_id, targets)
    return application_id, targets, child_ids


def _fetch_hybrid_correlations(client, application_id):
    return client.get(
        f"/api/applications/{application_id}/correlations",
        headers=_api_headers(),
    )


def test_hybrid_correlation_api_returns_candidates_without_merging_findings(
    hybrid_client, monkeypatch
):
    application_id, targets, child_ids = _prepare_hybrid_correlation_case(
        hybrid_client, monkeypatch
    )
    response = _fetch_hybrid_correlations(hybrid_client, application_id)
    assert response.status_code == 200
    _assert_correlation_candidate(response.get_json(), targets, child_ids)


def test_hybrid_outsystems_model_target_scan_persists_platform_health(hybrid_client):
    model_path = Path(__file__).resolve().parent / "fixtures" / "outsystems_model.json"
    model = json.loads(model_path.read_text(encoding="utf-8"))
    application_id = _create_hybrid(hybrid_client, "Customer Portal")

    added = _add_target(hybrid_client, application_id, "outsystems", "CustomerPortal.json")
    assert added.status_code == 201, added.get_json()
    target = added.get_json()["target"]
    assert target["schedule"] == "manual"

    response = hybrid_client.post(
        f"/api/applications/{application_id}/targets/{target['id']}/scan",
        json={"name": "CustomerPortal.json", "model": model},
        headers=_api_headers(),
    )
    assert response.status_code == 200, response.get_json()

    from backend.storage.scans import load_application

    result = response.get_json()["result"]
    child = load_application(result["application_id"])
    parent = load_application(application_id)
    assert child["platform"] == "OutSystems"
    assert child["health"]["low_code"]["platform"] == "OutSystems"
    assert child["target_context"]["target_id"] == target["id"]
    stored = next(item for item in parent["scan_targets"] if item["id"] == target["id"])
    assert stored["last_scan"]["application_id"] == child["id"]


def test_hybrid_target_inventory_requires_authentication(hybrid_client):
    application_id = _create_hybrid(hybrid_client, "Private Customer Platform")

    response = hybrid_client.get(
        f"/api/applications/{application_id}/targets"
    )

    assert response.status_code == 401

def test_model_target_failure_does_not_expose_exception_details(hybrid_client, monkeypatch):
    from backend import route_hybrid

    def fail_with_private_detail(*_args):
        raise RuntimeError("private filesystem path /srv/secguard/secrets.json")

    monkeypatch.setattr(route_hybrid, "_model_result", fail_with_private_detail)
    application_id = _create_hybrid(hybrid_client)
    target = _add_target(
        hybrid_client, application_id, "mendix", "CustomerApp.mpr"
    ).get_json()["target"]

    response = hybrid_client.post(
        f"/api/applications/{application_id}/targets/{target['id']}/scan",
        json={"model": {}},
        headers=_api_headers(),
    )

    assert response.status_code == 200
    assert response.get_json()["result"]["target_status"] == "failed"
    assert response.get_json()["result"]["error"] == "The model export could not be analysed."
    assert "private filesystem path" not in response.get_data(as_text=True)
    assert "secrets.json" not in response.get_data(as_text=True)
