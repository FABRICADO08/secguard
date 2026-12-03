"""Regression tests confirming role-based access enforcement is paused."""

from backend.config import settings
from backend.security import access_control
from tests import test_github_auth as auth_tests

github = auth_tests.github
sign_in = auth_tests.sign_in
ingest = auth_tests.ingest


def test_signed_in_users_can_view_all_applications_regardless_of_role(client, github, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ADMINS", frozenset({"rootadmin"}))
    first = ingest(client, tmp_path, "acme/billing")
    second = ingest(client, tmp_path, "acme/catalog")
    assert client.get("/api/applications").get_json()["applications"] == []
    sign_in(client)

    access_control.save_users([{
        "login": "octo",
        "role": access_control.USER,
        "applications": ["acme/billing"],
    }])

    assert client.get("/index.html").status_code == 200
    assert client.get("/settings.html").status_code == 200
    assert client.get("/access-control.html").status_code == 302
    assert client.get(f"/api/applications/{first}").status_code == 200
    assert client.get(f"/api/applications/{second}").status_code == 200
    visible = client.get("/api/applications").get_json()["applications"]
    assert {item["id"] for item in visible} == {first, second}


def test_role_management_api_is_paused_for_all_users(client, github, tmp_path):
    ingest(client, tmp_path, "acme/billing")
    sign_in(client)

    assert client.get("/api/admin/access-control").status_code == 404
    assert client.put("/api/admin/access-control", json={"users": []}).status_code == 404
