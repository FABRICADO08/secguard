from backend.config import settings
from backend.security import access_control
from tests import test_github_auth as auth_tests

github = auth_tests.github
sign_in = auth_tests.sign_in
ingest = auth_tests.ingest


def test_sec_user_only_sees_explicitly_assigned_applications(client, github, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ADMINS", frozenset({"rootadmin"}))
    first = ingest(client, tmp_path, "acme/billing")
    second = ingest(client, tmp_path, "acme/catalog")
    sign_in(client)

    access_control.save_users([{
        "login": "octo",
        "role": access_control.USER,
        "applications": ["acme/billing"],
    }])

    assert access_control.role_for("octo") == access_control.USER
    assert client.get("/access-control.html").status_code == 403
    assert client.get("/settings.html").status_code == 403
    assert client.get("/index.html").status_code == 403
    assert client.get(f"/api/applications/{first}").status_code == 200
    assert client.get(f"/api/applications/{second}").status_code == 404
    visible = client.get("/api/applications").get_json()["applications"]
    assert [item["id"] for item in visible] == [first]


def test_sec_administrator_can_access_every_application_and_manage_roles(client, github, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ADMINS", frozenset({"octo"}))
    first = ingest(client, tmp_path, "acme/billing")
    second = ingest(client, tmp_path, "acme/catalog")
    sign_in(client)

    assert access_control.role_for("octo") == access_control.ADMIN
    assert client.get("/access-control.html").status_code == 200
    assert client.get("/settings.html").status_code == 200
    assert client.get("/index.html").status_code == 200
    assert client.get(f"/api/applications/{first}").status_code == 200
    assert client.get(f"/api/applications/{second}").status_code == 200
    response = client.get("/api/admin/access-control")
    assert response.status_code == 200
    assert response.get_json()["users"][0]["role"] == access_control.ADMIN


def test_only_administrator_can_change_roles_and_assignments(client, github, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ADMINS", frozenset())
    application_id = ingest(client, tmp_path, "acme/billing")
    sign_in(client)
    payload = {"users": [{
        "login": "octo",
        "role": access_control.USER,
        "applications": ["acme/billing"],
    }]}

    assert client.get("/api/admin/access-control").status_code == 403
    assert client.put("/api/admin/access-control", json=payload).status_code == 403

    monkeypatch.setattr(settings, "ADMINS", frozenset({"octo"}))
    invalid = {"users": [{
        "login": "octo",
        "role": access_control.USER,
        "applications": ["acme/unknown"],
    }]}
    assert client.put("/api/admin/access-control", json=invalid).status_code == 400

    valid = {"users": [{
        "login": "octo",
        "role": access_control.ADMIN,
        "applications": [],
    }]}
    response = client.put("/api/admin/access-control", json=valid)
    assert response.status_code == 200
    assert response.get_json()["users"][0]["role"] == access_control.ADMIN
    assert client.get(f"/api/applications/{application_id}").status_code == 200


def test_environment_administrator_cannot_be_demoted(client, github, monkeypatch):
    monkeypatch.setattr(settings, "ADMINS", frozenset({"octo"}))
    sign_in(client)
    response = client.put("/api/admin/access-control", json={"users": [{
        "login": "octo",
        "role": access_control.USER,
        "applications": [],
    }]})
    assert response.status_code == 400
