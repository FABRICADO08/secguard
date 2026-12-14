"""OIDC trust follows the repositories a signed-in user has registered."""

from types import SimpleNamespace

from backend.security import github_oidc
from backend import route_repositories


def test_sync_registered_repositories_backfills_existing_and_removes_stale_trust(monkeypatch):
    saved = []
    initial = {
        "repositories": {
            "acme/one": ["another-user"],
            "acme/two": ["current-user"],
            "acme/unrelated": ["another-user"],
        }
    }
    monkeypatch.setattr(github_oidc.portfolio_settings, "load", lambda _document: initial)
    monkeypatch.setattr(
        github_oidc.portfolio_settings,
        "save",
        lambda document, payload: saved.append((document, payload)),
    )

    github_oidc.sync_registered_repositories(
        {"Acme/One", "acme/two"},
        {"acme/one"},
        "Current-User",
    )

    assert len(saved) == 1
    assert saved[0][0] == github_oidc.DOCUMENT
    assert saved[0][1]["repositories"] == {
        "acme/one": ["another-user", "current-user"],
        "acme/unrelated": ["another-user"],
    }


def test_repository_portfolio_backfills_oidc_trust_for_writable_repositories_on_any_default_branch(monkeypatch):
    captured = {}
    user = SimpleNamespace(
        login="owner",
        repositories={
            "acme/eligible": {"can_trigger": True, "default_branch": "main"},
            "acme/read-only": {"can_trigger": False, "default_branch": "main"},
            "acme/non-main": {"can_trigger": True, "default_branch": "develop"},
        },
    )
    registered = {"acme/eligible", "acme/read-only", "acme/non-main"}
    monkeypatch.setattr(route_repositories, "_managed_repositories", lambda _user: registered)
    monkeypatch.setattr(route_repositories, "_application_name", lambda key, _application: key)
    monkeypatch.setattr(route_repositories, "_scan_summary", lambda _application: None)
    monkeypatch.setattr(
        github_oidc,
        "sync_registered_repositories",
        lambda saved, eligible, owner, default_branches=None: captured.update(
            registered=saved, eligible=eligible, owner=owner, default_branches=default_branches
        ),
    )

    items = route_repositories._registered_repository_items(user, {})

    assert len(items) == 3
    assert captured == {
        "registered": registered,
        "eligible": {"acme/eligible", "acme/non-main"},
        "owner": "owner",
        "default_branches": {
            "acme/eligible": "main",
            "acme/read-only": "main",
            "acme/non-main": "develop",
        },
    }


def test_sync_registered_repositories_persists_default_branch_for_oidc_validation(monkeypatch):
    saved = {}

    monkeypatch.setattr(
        github_oidc.portfolio_settings,
        "load",
        lambda document: saved.get(document, {}),
    )
    monkeypatch.setattr(
        github_oidc.portfolio_settings,
        "save",
        lambda document, payload: saved.__setitem__(document, payload),
    )

    github_oidc.sync_registered_repositories(
        {"Acme/Portal"},
        {"acme/portal"},
        "Owner",
        {"Acme/Portal": "develop"},
    )

    assert saved[github_oidc.DEFAULT_BRANCHES_DOCUMENT] == {
        "branches": {"acme/portal": "develop"}
    }
    assert github_oidc._default_branch("acme/portal") == "develop"


def test_repository_registration_accepts_writable_non_main_default_branch():
    user = SimpleNamespace(
        login="owner",
        repositories={
            "acme/portal": {"name": "acme/portal", "can_trigger": True, "default_branch": "develop"}
        },
    )

    repository, error = route_repositories._registration_error(user, "acme/portal")

    assert error is None
    assert repository["default_branch"] == "develop"
