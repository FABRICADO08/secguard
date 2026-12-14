from backend.security import github_auth


def test_legacy_applications_url_redirects_to_portfolio(client, monkeypatch):
    monkeypatch.setattr(github_auth, "enabled", lambda: False)

    response = client.get("/applications.html", follow_redirects=False)

    assert response.status_code == 301
    assert response.headers["Location"] == "/dashboard.html#add-system"


def test_manage_systems_page_keeps_administration_workflows_available(client, monkeypatch):
    monkeypatch.setattr(github_auth, "enabled", lambda: False)

    response = client.get("/manage-systems.html")

    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "Manage systems" in html
    assert "/js/applications.js" in html


def test_successful_sign_in_defaults_to_the_portfolio():
    assert github_auth.DEFAULT_LANDING == "/dashboard.html"
