"""GitHub repository registration and workflow lifecycle tests."""

import pytest

from backend import app as app_module
from backend.config import settings
from backend.repository.scanner import scan_repository
from backend.route_repositories import _repository_from_url
from backend.security import github_auth
from backend.storage import scans, audit, sessions as session_store

from tests.test_github_auth import (
    FakeResponse,
    REPOS,
    _fake_identity_response,
    _fake_actions_response,
    _fake_workflow_file_response,
    client,
    github,
    ingest,
    sign_in,
)


def test_registration_rejects_non_github_repository_url(client, github):
    sign_in(client)
    response = client.post(
        "/api/repositories/register",
        json={"url": "https://example.com/acme/api"},
    )
    assert response.status_code == 400


def test_user_can_register_repository_by_url_and_only_registered_apps_are_listed(client, github):
    sign_in(client)
    added = client.post(
        "/api/repositories/register",
        json={"url": "https://github.com/acme/api"},
    )
    assert added.status_code == 201
    listed = client.get("/api/repositories").get_json()["repositories"]
    assert [item["name"] for item in listed] == ["acme/api"]
    assert client.post("/api/repositories/acme/api/scan").status_code == 202



def test_public_repository_with_write_access_can_be_registered(client, github):
    sign_in(client)
    response = client.post(
        "/api/repositories/register",
        json={"url": "https://github.com/acme/public"},
    )
    assert response.status_code == 201
    assert response.get_json()["first_scan_started"] is True
    assert client.post("/api/repositories/acme/public/scan").status_code == 202


def test_registration_installs_daily_and_manual_workflow(client, github):
    sign_in(client)
    added = client.post(
        "/api/repositories/register",
        json={"url": "https://github.com/acme/api"},
    )
    result = added.get_json()
    assert added.status_code == 201 and result["success"] is True
    assert result["workflow_created"] is True
    assert result["workflow_path"] == ".github/workflows/secguard.yml"
    assert result["daily_schedule"] is True and result["manual_dispatch"] is True
    assert any(
        method == "PUT" and url.endswith("/contents/.github/workflows/secguard.yml")
        for method, url, _ in github
    )


def test_user_cannot_register_repository_without_write_access(client, github):
    sign_in(client)
    response = client.post(
        "/api/repositories/register",
        json={"url": "https://github.com/acme/docs"},
    )
    assert response.status_code == 403



def test_existing_workflow_is_preserved_when_registering_repository(client, github, monkeypatch):
    import base64

    sign_in(client)
    existing = "name: Existing workflow" + chr(10) + "on:" + chr(10) + "  workflow_dispatch:" + chr(10)
    calls = []

    def existing_workflow(method, path, token, **kwargs):
        calls.append((method, path, kwargs))
        return FakeResponse(
            200,
            {"content": base64.b64encode(existing.encode()).decode()},
        )

    monkeypatch.setattr(github_auth, "_api", existing_workflow)
    response = client.post(
        "/api/repositories/register",
        json={"url": "https://github.com/acme/api"},
    )

    assert response.status_code == 201
    assert response.get_json()["workflow_created"] is False
    assert response.get_json()["workflow_installed"] is True
    assert response.get_json()["daily_schedule"] is False
    assert response.get_json()["manual_dispatch"] is True
    assert len(calls) == 1 and calls[0][0] == "GET"


def test_required_check_status_endpoint_validates_commit_sha_and_returns_diagnostic(client, github, monkeypatch):
    sign_in(client)
    observed = {}

    def diagnostic(user, repository, sha):
        observed["repository"] = repository["name"]
        observed["sha"] = sha
        return {
            "state": "policy_failed",
            "required_check": "SecGuard PR gate",
            "message": "The pull-request gate rejected the change.",
            "check_run_id": 17,
            "details_url": "https://github.com/acme/api/actions/runs/42/job/17",
            "conclusion": "failure",
        }

    monkeypatch.setattr(github_auth, "required_check_status", diagnostic)
    invalid = client.get("/api/repositories/acme/api/required-check-status?sha=abc")
    assert invalid.status_code == 400

    sha = "a" * 40
    response = client.get(f"/api/repositories/acme/api/required-check-status?sha={sha}")
    assert response.status_code == 200
    assert response.get_json()["diagnostic"]["state"] == "policy_failed"
    assert observed == {"repository": "acme/api", "sha": sha}



def test_workflow_scan_status_queries_registered_default_branch(monkeypatch):
    calls = []

    def fake_api(method, path, token, params=None, **kwargs):
        calls.append((method, path, token, params))
        if path.endswith("/runs"):
            return FakeResponse(payload={"workflow_runs": [{
                "id": 91, "name": "SecGuard", "status": "in_progress",
                "conclusion": None, "event": "workflow_dispatch",
                "head_branch": "trunk", "head_sha": "abc123",
                "created_at": "2026-12-14T08:00:00Z",
                "updated_at": "2026-12-14T08:01:00Z",
                "html_url": "https://github.com/acme/api/actions/runs/91",
            }]})
        return FakeResponse(payload={"jobs": []})

    monkeypatch.setattr(github_auth, "_api", fake_api)
    user = github_auth.GitHubUser(login="octo", name="Octo Cat", avatar_url="", token="gho_test")

    run = github_auth.workflow_scan_status(user, {
        "name": "acme/api",
        "default_branch": "trunk",
    })

    assert run["head_branch"] == "trunk"
    assert calls[0][3] == {"branch": "trunk", "per_page": 1}


def test_workflow_scan_status_uses_the_repository_default_branch(monkeypatch):
    calls = []

    def fake_api(method, path, token, **kwargs):
        calls.append((method, path, kwargs.get("params") or {}))
        if path.endswith("/actions/workflows/secguard.yml/runs"):
            return FakeResponse(payload={"workflow_runs": [{
                "id": 88,
                "name": "SecGuard",
                "status": "completed",
                "conclusion": "success",
                "event": "workflow_dispatch",
                "head_branch": "trunk",
                "head_sha": "a" * 40,
                "created_at": "2026-12-14T08:00:00Z",
                "updated_at": "2026-12-14T08:05:00Z",
                "html_url": "https://github.com/acme/legacy/actions/runs/88",
            }]})
        return FakeResponse(payload={"jobs": []})

    monkeypatch.setattr(github_auth, "_api", fake_api)
    user = github_auth.GitHubUser(login="octo", name="Octo Cat", avatar_url="", token="gho_test")

    run = github_auth.workflow_scan_status(
        user,
        {"name": "acme/legacy", "default_branch": "trunk"},
    )

    assert run["head_branch"] == "trunk"
    assert calls[0][2] == {"branch": "trunk", "per_page": 1}

def test_manual_scan_inspects_and_refreshes_workflow_before_dispatch(client, github, monkeypatch):
    from backend import route_repositories
    from backend.security import github_workflow

    sign_in(client)
    calls = []

    workflow = {
        **github_workflow._status(github_workflow.WORKFLOW_TEMPLATE),
        "workflow_created": False,
        "workflow_updated": True,
        "workflow_path": github_workflow.WORKFLOW_PATH,
    }

    def inspect_and_update(_auth, _user, _repository):
        calls.append("inspect-and-update")
        return workflow

    def dispatch(_user, _repository):
        calls.append("dispatch")
        return FakeResponse(204)

    monkeypatch.setattr(route_repositories.github_workflow, "ensure_workflow", inspect_and_update)
    monkeypatch.setattr(github_auth, "dispatch_workflow", dispatch)

    response = client.post("/api/repositories/acme/api/scan")

    assert response.status_code == 202
    assert calls == ["inspect-and-update", "dispatch"]
    assert response.json["workflow_updated"] is True
    assert response.json["workflow_path"] == ".github/workflows/secguard.yml"
    assert response.json["workflow_status"]["secguard_action_current"] is True


def test_manual_scan_refuses_to_dispatch_incomplete_legacy_workflow(client, github, monkeypatch):
    from backend import route_repositories
    from backend.security import github_workflow

    sign_in(client)
    calls = []
    stale_workflow = github_workflow.WORKFLOW_TEMPLATE.replace(
        f"FABRICADO08/secguard@{github_workflow.SECGUARD_ACTION_SHA}",
        "FABRICADO08/secguard@42b41922c77c4652be47528f30f0d805bb9c7777",
    ).replace("  workflow_dispatch:", "")

    def inspect_legacy_workflow(_auth, _user, _repository):
        calls.append("inspect")
        return {
            **github_workflow._status(stale_workflow),
            "workflow_created": False,
            "workflow_updated": False,
            "workflow_path": github_workflow.WORKFLOW_PATH,
        }

    def dispatch(_user, _repository):
        calls.append("dispatch")
        return FakeResponse(204)

    monkeypatch.setattr(route_repositories.github_workflow, "ensure_workflow", inspect_legacy_workflow)
    monkeypatch.setattr(github_auth, "dispatch_workflow", dispatch)

    response = client.post("/api/repositories/acme/api/scan")

    assert response.status_code == 409
    assert response.json["code"] == "workflow_not_ready"
    assert "workflow_dispatch trigger is missing" in response.json["workflow_issues"]
    assert "SecGuard action pin is not the current validated release" in response.json["workflow_issues"]
    assert calls == ["inspect"]


def test_manual_scan_updates_legacy_workflow_before_dispatch(client, github, monkeypatch):
    from backend import route_repositories
    from backend.security import github_workflow

    sign_in(client)
    calls = []

    def inspect_and_update(_auth, _user, _repository):
        calls.append("inspect")
        return {
            **github_workflow._status(github_workflow.WORKFLOW_TEMPLATE),
            "workflow_created": False,
            "workflow_updated": True,
            "workflow_path": github_workflow.WORKFLOW_PATH,
        }

    def dispatch(_user, _repository):
        assert calls == ["inspect"]
        calls.append("dispatch")
        return FakeResponse(204)

    monkeypatch.setattr(route_repositories.github_workflow, "ensure_workflow", inspect_and_update)
    monkeypatch.setattr(github_auth, "dispatch_workflow", dispatch)

    response = client.post("/api/repositories/acme/api/scan")

    assert response.status_code == 202
    assert response.json["workflow_updated"] is True
    assert response.json["workflow_status"]["secguard_action_current"] is True
    assert calls == ["inspect", "dispatch"]


def test_batch_workflow_refresh_updates_all_registered_writable_repositories(client, github, monkeypatch):
    from backend import route_repositories
    from backend.security import github_workflow

    sign_in(client)
    registered = client.post("/api/repositories/register", json={"url": "https://github.com/acme/api"})
    assert registered.status_code == 201
    calls = []

    def refresh(_auth, _user, repository):
        calls.append(repository["name"])
        return {
            **github_workflow._status(github_workflow.WORKFLOW_TEMPLATE),
            "workflow_created": False,
            "workflow_updated": True,
            "workflow_path": github_workflow.WORKFLOW_PATH,
        }

    monkeypatch.setattr(route_repositories.github_workflow, "ensure_workflow", refresh)

    response = client.post("/api/repositories/refresh-workflows?offset=0")

    assert response.status_code == 200
    assert response.json["checked"] == 1
    assert response.json["updated"] == ["acme/api"]
    assert response.json["current"] == []
    assert response.json["remaining"] == 0
    assert response.json["next_offset"] is None
    assert calls == ["acme/api"]


def test_batch_workflow_refresh_requires_sign_in_and_valid_offset(client, github):
    assert client.post("/api/repositories/refresh-workflows").status_code == 401
    sign_in(client)
    invalid = client.post("/api/repositories/refresh-workflows?offset=-1")
    assert invalid.status_code == 400
    assert "offset must be a non-negative integer" in invalid.json["error"]



def test_github_session_persists_immutable_numeric_subject_id(client, github):
    with client:
        sign_in(client)
        user = github_auth.current_user()
        assert user.user_id == 1234567
        assert session_store.get("user", __import__("flask").session["sid"])["user_id"] == 1234567


def test_legacy_github_session_without_subject_id_remains_readable():
    user = github_auth._decode({
        "login": "legacy-user",
        "name": "Legacy User",
        "avatar_url": "",
        "token": "token",
        "repositories": {},
        "expires": 0,
    })
    assert user.login == "legacy-user"
    assert user.user_id == 0



def test_new_github_session_rejects_missing_immutable_subject_id():
    with pytest.raises(ValueError, match="immutable numeric user ID"):
        github_auth._store_github_session(
            {"login": "octo", "name": "Octo Cat", "avatar_url": ""},
            "token",
            {},
        )



def test_github_sign_in_and_logout_write_auditable_identity_events(client, github):
    with client:
        sign_in(client)
        signed_in, sign_in_total = audit.search({"action": "auth.github.sign_in"}, limit=10)
        assert sign_in_total == 1
        assert signed_in[0]["actor"] == "github:1234567"
        assert signed_in[0]["metadata"] == {"provider": "github", "subject_id": 1234567}
        assert signed_in[0]["request_id"]

        response = client.post("/auth/logout")
        assert response.status_code == 200
        assert client.get("/api/auth/me").get_json()["authenticated"] is False

        signed_out, sign_out_total = audit.search({"action": "auth.github.logout"}, limit=10)
        assert sign_out_total == 1
        assert signed_out[0]["actor"] == "github:1234567"
        assert signed_out[0]["metadata"] == {"provider": "github", "subject_id": 1234567}
