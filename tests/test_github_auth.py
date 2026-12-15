import importlib
from urllib.parse import parse_qs, urlparse

import pytest

from backend import app as app_module
from backend.config import settings
from backend.repository.scanner import scan_repository
from backend.route_repositories import _repository_from_url
from backend.security import github_auth
from backend.storage import scans
from backend.storage import audit, sessions as session_store


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise github_auth.requests.HTTPError(str(self.status_code))


REPOS = [
    {"full_name": "acme/api", "private": True, "html_url": "https://github.com/acme/api", "default_branch": "main",
     "permissions": {"pull": True, "push": True}},
    {"full_name": "acme/docs", "private": False, "html_url": "https://github.com/acme/docs", "default_branch": "trunk",
     "permissions": {"pull": True, "push": False}},
    {"full_name": "acme/legacy", "private": False, "html_url": "https://github.com/acme/legacy", "default_branch": "trunk",
     "permissions": {"pull": True, "push": True}},
    {"full_name": "acme/public", "private": False, "html_url": "https://github.com/acme/public", "default_branch": "main",
     "permissions": {"pull": True, "push": True}},
]


def _fake_identity_response(url):
    if url.endswith("/login/oauth/access_token"):
        return FakeResponse(payload={"access_token": "gho_test"})
    if url.endswith("/user"):
        return FakeResponse(payload={"id": 1234567, "login": "octo", "name": "Octo Cat", "avatar_url": ""})
    if url.endswith("/user/repos"):
        return FakeResponse(payload=REPOS)
    return None


def _fake_actions_response(url):
    if url.endswith("/dispatches"):
        return FakeResponse(204)
    if url.endswith("/actions/workflows/secguard.yml/runs"):
        return FakeResponse(payload={"workflow_runs": [{
            "id": 42, "name": "SecGuard", "status": "in_progress",
            "conclusion": None, "event": "workflow_dispatch",
            "head_branch": "main", "head_sha": "abc123",
            "created_at": "2026-12-07T08:00:00Z",
            "updated_at": "2026-12-07T08:01:00Z",
            "html_url": "https://github.com/acme/api/actions/runs/42",
        }]})
    if url.endswith("/actions/runs/42/jobs"):
        return FakeResponse(payload={"jobs": [{
            "name": "scan", "status": "in_progress", "conclusion": None,
            "steps": [
                {"name": "Checkout", "status": "completed", "conclusion": "success"},
                {"name": "Scan", "status": "in_progress", "conclusion": None},
            ],
        }]})
    return None


def _fake_workflow_file_response(method, url):
    if "/contents/.github/workflows/secguard.yml" in url and method == "GET":
        return FakeResponse(404)
    if "/contents/.github/workflows/secguard.yml" in url and method == "PUT":
        return FakeResponse(201, {"content": {"path": ".github/workflows/secguard.yml"}})
    return None


@pytest.fixture
def github(monkeypatch):
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        for response in (
            _fake_identity_response(url),
            _fake_actions_response(url),
            _fake_workflow_file_response(method, url),
        ):
            if response is not None:
                return response
        return FakeResponse(404)

    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "client")
    monkeypatch.setattr(settings, "GITHUB_CLIENT_SECRET", "secret")
    monkeypatch.setattr(github_auth, "github_request", fake_request)
    return calls

@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(scans, "APPLICATIONS_DIR", tmp_path / "applications")
    monkeypatch.setattr(session_store, "SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(audit, "AUDIT_FILE", tmp_path / "audit.jsonl")
    app_module.app.config.update(TESTING=True)
    return app_module.app.test_client()


def ingest(client, tmp_path, name):
    root = tmp_path / name.replace("/", "_")
    root.mkdir(exist_ok=True)
    (root / "app.py").write_text("def main():\n    return 1\n")
    response = client.post("/api/repository/scans", json=scan_repository(root, {"name": name}))
    assert response.status_code == 201, response.get_json()
    return response.get_json()["application_id"]


def sign_in(client):
    login = client.get("/auth/github/login")
    assert login.status_code == 302
    query = parse_qs(urlparse(login.headers["Location"]).query)
    assert query["code_challenge_method"] == ["S256"] and query["client_id"] == ["client"]
    callback = client.get(f"/auth/github/callback?code=abc&state={query['state'][0]}")
    assert callback.status_code == 302
    return query


@pytest.mark.parametrize(
    "value,expected",
    [
        ("https://github.com/acme/api", "acme/api"),
        ("https://www.github.com/acme/api/", "acme/api"),
        ("https://github.com/acme/api.git", "acme/api"),
    ],
)
def test_repository_url_onboarding_accepts_supported_github_urls(value, expected):
    assert _repository_from_url(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "http://github.com/acme/api",
        "git@github.com:acme/api.git",
        "https://github.com/acme/api/issues",
        "https://github.com/acme",
        "https://github.com/acme/api?tab=readme",
        "https://example.com/acme/api",
    ],
)
def test_repository_url_onboarding_rejects_unsupported_urls(value):
    assert _repository_from_url(value) is None


def test_registration_accepts_non_main_default_branch(client, github):
    sign_in(client)
    response = client.post("/api/repositories/register", json={"url": "https://github.com/acme/legacy"})
    assert response.status_code == 201
    assert response.get_json()["first_scan_started"] is True


def test_login_redirect_uri_is_the_registered_callback(client, github):
    login = client.get("/auth/github/login", base_url="https://secguard.example")
    query = parse_qs(urlparse(login.headers["Location"]).query)
    assert query["redirect_uri"] == ["https://secguard.example/auth/github/callback"]

    callback = client.get(
        f"/auth/github/callback?code=abc&state={query['state'][0]}",
        base_url="https://secguard.example",
    )
    assert callback.status_code == 302
    exchange = next(kwargs for _, url, kwargs in github if url.endswith("/access_token"))
    assert exchange["data"]["redirect_uri"] == "https://secguard.example/auth/github/callback"


def test_configured_callback_url_wins(client, github, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CALLBACK_URL", "https://secguard.example/auth/github/callback")
    login = client.get("/auth/github/login")
    query = parse_qs(urlparse(login.headers["Location"]).query)
    assert query["redirect_uri"] == ["https://secguard.example/auth/github/callback"]


def test_forwarded_headers_decide_the_derived_callback(client, github, monkeypatch):
    monkeypatch.setattr(settings, "PROXY_DEPTH", 1)
    from werkzeug.middleware.proxy_fix import ProxyFix

    proxied = ProxyFix(app_module.app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)
    proxied_client = app_module.app.test_client()
    app_module.app.wsgi_app = proxied
    try:
        login = proxied_client.get(
            "/auth/github/login",
            base_url="http://10.0.0.2:8000",
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "secguard.example"},
        )
    finally:
        app_module.app.wsgi_app = proxied.app

    query = parse_qs(urlparse(login.headers["Location"]).query)
    assert query["redirect_uri"] == ["https://secguard.example/auth/github/callback"]


def test_login_requires_matching_state(client, github):
    client.get("/auth/github/login")
    assert client.get("/auth/github/callback?code=abc&state=forged").status_code == 400
    assert client.get("/api/auth/me").get_json()["authenticated"] is False


def test_pkce_verifier_is_sent_with_the_code(client, github):
    sign_in(client)
    exchange = next(kwargs for _, url, kwargs in github if url.endswith("/access_token"))
    assert exchange["data"]["code_verifier"] and exchange["data"]["code"] == "abc"
    me = client.get("/api/auth/me").get_json()
    assert me["authenticated"] and me["user"]["login"] == "octo" and me["user"]["repositories"] == 4


def test_results_only_visible_for_accessible_repositories(client, github, tmp_path):
    visible_id = ingest(client, tmp_path, "acme/api")
    hidden_id = ingest(client, tmp_path, "other/secret")
    _assert_signed_out_results_are_hidden(client, visible_id)

    sign_in(client)
    _assert_signed_in_repository_visibility(client, visible_id, hidden_id)
    client.post("/auth/logout")
    assert client.get(f"/api/applications/{visible_id}").status_code == 404


def _assert_signed_out_results_are_hidden(client, visible_id):
    assert client.get("/api/repositories").status_code == 401
    assert client.get("/api/applications").get_json()["applications"] == []
    assert client.get(f"/api/applications/{visible_id}/findings").status_code == 404


def _assert_signed_in_repository_visibility(client, visible_id, hidden_id):
    client.post("/api/repositories/register", json={"url": "https://github.com/acme/api"})
    _assert_shared_application_list(client, visible_id, hidden_id)
    _assert_shared_application_details(client, visible_id, hidden_id)
    _assert_shared_repository_cards(client, visible_id, hidden_id)


def _assert_shared_application_list(client, visible_id, hidden_id):
    listed = {item["id"] for item in client.get("/api/applications").get_json()["applications"]}
    assert listed == {visible_id, hidden_id}


def _assert_shared_application_details(client, visible_id, hidden_id):
    assert client.get(f"/api/applications/{visible_id}/quality").status_code == 200
    for path in ("", "/findings", "/sbom", "/quality"):
        assert client.get(f"/api/applications/{hidden_id}{path}").status_code == 200


def _assert_shared_repository_cards(client, visible_id, hidden_id):
    repositories = client.get("/api/repositories").get_json()["repositories"]
    by_name = {item["name"]: item for item in repositories}
    assert set(by_name) == {"acme/api", "other/secret"}
    assert by_name["acme/api"]["latest_scan"]["id"] == visible_id
    assert by_name["other/secret"]["latest_scan"]["id"] == hidden_id
    assert by_name["other/secret"]["can_trigger"] is False
    assert len(repositories) == 2


def _assert_registered_repository_can_be_scanned(client, github):
    registered = client.post("/api/repositories/register", json={"url": "https://github.com/acme/api"})
    assert registered.status_code == 201
    assert registered.get_json()["first_scan_started"] is True
    from backend.security import github_oidc
    assert github_oidc._trusted("acme/api")
    response = client.post("/api/repositories/acme/api/scan")
    assert response.status_code == 202
    method, url, kwargs = github[-1]
    assert method == "POST"
    assert url.endswith("/repos/acme/api/actions/workflows/secguard.yml/dispatches")
    assert kwargs["json"] == {"ref": "main"}


@pytest.mark.parametrize(("conclusion", "step_conclusion"), [("failure", "failure"), ("cancelled", "cancelled")])
def test_workflow_scan_status_exposes_failed_step_names(monkeypatch, conclusion, step_conclusion):
    responses = iter([
        FakeResponse(payload={"workflow_runs": [{
            "id": 77, "name": "SecGuard", "status": "completed",
            "conclusion": conclusion, "event": "push", "head_branch": "main",
            "head_sha": "deadbeef", "created_at": "2026-12-07T08:00:00Z",
            "updated_at": "2026-12-07T08:02:00Z",
            "html_url": "https://github.com/acme/api/actions/runs/77",
        }]}),
        FakeResponse(payload={"jobs": [{
            "name": "scan", "status": "completed", "conclusion": conclusion,
            "steps": [{"name": "Run scanner", "status": "completed", "conclusion": step_conclusion}],
        }]}),
    ])
    monkeypatch.setattr(github_auth, "_api", lambda *args, **kwargs: next(responses))
    user = github_auth.GitHubUser(login="octo", name="Octo Cat", avatar_url="", token="gho_test")
    run = github_auth.workflow_scan_status(user, {"name": "acme/api"})
    assert run["status"] == "completed" and run["conclusion"] == conclusion
    assert run["scan_outcome"] == ("cancelled" if conclusion == "cancelled" else "failed")
    assert run["failed_steps"] == ["scan: Run scanner"]


def _assert_live_scan_progress(response):
    assert response.status_code == 200
    run = response.get_json()["run"]
    assert run["status"] == "in_progress"
    assert run["event"] == "workflow_dispatch"
    assert run["head_branch"] == "main"
    assert run["completed_steps"] == 1
    assert run["total_steps"] == 2
    assert run["progress_percent"] == 50
    assert run["failed_steps"] == []
    assert run["html_url"].endswith("/42")


def test_scan_status_exposes_live_workflow_progress(client, github):
    assert client.get("/api/repositories/acme/api/scan-status").status_code == 401
    sign_in(client)
    _assert_live_scan_progress(client.get("/api/repositories/acme/api/scan-status"))


def test_manual_scan_dispatches_the_workflow(client, github):
    assert client.post("/api/repositories/acme/api/scan").status_code == 401
    sign_in(client)
    assert client.post("/api/repositories/acme/api/scan").status_code == 202
    _assert_registered_repository_can_be_scanned(client, github)
    assert client.post("/api/repositories/acme/docs/scan").status_code == 403
    assert client.post("/api/repositories/other/secret/scan").status_code == 404


def test_without_github_configured_everything_stays_open(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    application_id = ingest(client, tmp_path, "acme/api")
    assert client.get("/auth/github/login").status_code == 404
    assert client.get(f"/api/applications/{application_id}").status_code == 200
    names = [item["name"] for item in client.get("/api/repositories").get_json()["repositories"]]
    assert names == ["acme/api"]


def test_workflow_application_name_is_used(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    root = tmp_path / "named"
    root.mkdir()
    (root / "app.py").write_text("app = True\n")
    report = scan_repository(root, {"name": "acme/api", "application_name": "  Customer   Portal "})
    application_id = client.post("/api/repository/scans", json=report).get_json()["application_id"]
    assert client.get(f"/api/applications/{application_id}").get_json()["application"]["name"] == "Customer Portal"
    assert client.get("/api/repositories").get_json()["repositories"][0]["display_name"] == "Customer Portal"

    too_long = scan_repository(root, {"name": "acme/api", "application_name": "x" * 81})
    assert client.post("/api/repository/scans", json=too_long).status_code == 400


def test_rename_application(client, github, tmp_path):
    application_id = ingest(client, tmp_path, "acme/api")
    assert client.put("/api/repositories/acme/api/name", json={"name": "Billing"}).status_code == 401

    sign_in(client)
    client.post("/api/repositories/register", json={"url": "https://github.com/acme/api"})
    _assert_repositories_can_be_renamed(client)
    _assert_application_rename_succeeds(client, application_id)
    _assert_renamed_name_is_used_for_new_scans(client, tmp_path)
    _assert_invalid_and_forbidden_renames(client)


def _assert_repositories_can_be_renamed(client):
    listed = client.get("/api/repositories").get_json()["repositories"]
    assert [(item["display_name"], item["can_rename"]) for item in listed] == [("api", True)]


def _assert_application_rename_succeeds(client, application_id):
    response = client.put("/api/repositories/acme/api/name", json={"name": " Billing  Service "})
    assert response.status_code == 200 and response.get_json()["name"] == "Billing Service"
    assert client.get(f"/api/applications/{application_id}").get_json()["application"]["name"] == "Billing Service"
    assert client.get("/api/repositories").get_json()["repositories"][0]["display_name"] == "Billing Service"


def _assert_renamed_name_is_used_for_new_scans(client, tmp_path):
    (tmp_path / "newer").mkdir()
    newer_id = ingest(client, tmp_path / "newer", "acme/api")
    assert client.get(f"/api/applications/{newer_id}").get_json()["application"]["name"] == "Billing Service"


def _assert_invalid_and_forbidden_renames(client):
    assert client.put("/api/repositories/acme/api/name", json={"name": "   "}).status_code == 400
    assert client.put("/api/repositories/acme/docs/name", json={"name": "Docs"}).status_code == 403
    assert client.put("/api/repositories/other/secret/name", json={"name": "Mine"}).status_code == 404


def _assert_signed_out_pages_redirect(client):
    for path in ("/", "/applications.html", "/dashboard.html?period=90"):
        response = client.get(path)
        assert response.status_code == 302
        assert response.headers["Location"].startswith("/login.html?next=")


def _assert_login_page_starts_oauth(client):
    login_page = client.get("/login.html")
    assert login_page.status_code == 302
    assert login_page.headers["Location"].startswith("/auth/github/login?next=")
    assert client.get("/css/views.css").status_code == 200
    assert client.get("/js/login.js").status_code == 200


def _assert_legacy_portfolio_redirect(client):
    legacy = client.get("/applications.html", follow_redirects=False)
    assert legacy.status_code == 301
    assert legacy.headers["Location"] == "/dashboard.html#add-system"
    assert client.get("/login.html").headers["Location"] == "/dashboard.html"


def test_pages_send_signed_out_users_to_the_sign_in_page(client, github):
    _assert_signed_out_pages_redirect(client)
    _assert_login_page_starts_oauth(client)
    sign_in(client)
    _assert_legacy_portfolio_redirect(client)


def test_login_page_starts_oauth_and_preserves_safe_return_page(client, github):
    response = client.get(
        "/login.html?next=/application-health.html%3Fid%3Dabc123"
    )

    assert response.status_code == 302
    location = urlparse(response.headers["Location"])
    assert location.path == "/auth/github/login"
    assert parse_qs(location.query)["next"] == [
        "/application-health.html?id=abc123"
    ]


def test_pages_stay_open_without_github_sign_in(client):
    response = client.get("/applications.html", follow_redirects=True)
    assert response.status_code == 200
    assert response.request.path == "/dashboard.html"
    assert client.get("/login.html").status_code == 200


def test_sign_in_returns_to_the_requested_page(client, github):
    login = client.get("/auth/github/login?next=/application-health.html%3Fid%3Dabc123")
    state = parse_qs(urlparse(login.headers["Location"]).query)["state"][0]

    callback = client.get(f"/auth/github/callback?code=abc&state={state}")

    assert callback.headers["Location"] == "/application-health.html?id=abc123"


@pytest.mark.parametrize(
    "target",
    ["//evil.example", "https://evil.example/", "/\\evil.example", "/../etc/passwd", "/login.html", "javascript:alert(1)"],
)
def test_sign_in_never_returns_to_another_site(client, github, target):
    login = client.get("/auth/github/login", query_string={"next": target})
    state = parse_qs(urlparse(login.headers["Location"]).query)["state"][0]

    callback = client.get(f"/auth/github/callback?code=abc&state={state}")

    assert callback.headers["Location"] == "/dashboard.html"


def test_failed_sign_in_shows_the_sign_in_page(client, github):
    client.get("/auth/github/login")
    response = client.get("/auth/github/callback?code=abc&state=forged")

    assert response.status_code == 400
    assert "/js/login.js" in response.get_data(as_text=True)


def test_sign_in_survives_a_restart_between_login_and_callback(client, github):
    """App Service restarts the container mid-login: a fresh client (new
    cookies) completes the handshake because the state is not in the cookie."""

    login = client.get("/auth/github/login")
    state = parse_qs(urlparse(login.headers["Location"]).query)["state"][0]

    restarted = app_module.app.test_client()
    callback = restarted.get(f"/auth/github/callback?code=abc&state={state}")

    assert callback.status_code == 302
    me = restarted.get("/api/auth/me").get_json()
    assert me["authenticated"] and me["user"]["login"] == "octo"


def test_session_survives_a_process_restart(client, github):
    """Sessions live in the shared store, so a new worker still knows them."""

    sign_in(client)

    payload = session_store.get("user", "anything")
    assert payload is None  # unknown ids stay unknown

    restarted = app_module.app.test_client()
    restarted.set_cookie("session", client.get_cookie("session").value)
    assert restarted.get("/api/auth/me").get_json()["authenticated"] is True


def test_oauth_state_is_single_use(client, github):
    """A leaked code cannot be replayed: popping the state consumes it."""

    login = client.get("/auth/github/login")
    state = parse_qs(urlparse(login.headers["Location"]).query)["state"][0]

    assert client.get(f"/auth/github/callback?code=abc&state={state}").status_code == 302
    assert client.get(f"/auth/github/callback?code=abc&state={state}").status_code == 400


def test_expired_pending_state_is_rejected(client, github, monkeypatch):
    login = client.get("/auth/github/login")
    state = parse_qs(urlparse(login.headers["Location"]).query)["state"][0]

    pending = session_store.get("pending", state)
    pending["expires"] = 0
    session_store.put("pending", state, pending)

    assert client.get(f"/auth/github/callback?code=abc&state={state}").status_code == 400


def test_logout_removes_the_shared_session(client, github):
    sign_in(client)
    session_id = client.get("/api/auth/me").get_json()
    assert session_id["authenticated"]

    client.post("/auth/logout")

    assert client.get("/api/auth/me").get_json()["authenticated"] is False


def test_secret_key_is_derived_from_the_oauth_client_secret(monkeypatch):
    """Restarts keep signing cookies the same way without SECGUARD_SECRET_KEY."""

    monkeypatch.setenv("SECGUARD_SECRET_KEY", "")
    monkeypatch.setenv("SECGUARD_GITHUB_CLIENT_SECRET", "oauth-secret")

    import backend.config.settings as reloaded

    importlib.reload(reloaded)
    try:
        first = reloaded.SECRET_KEY
        assert first and first != "oauth-secret"

        importlib.reload(reloaded)
        assert reloaded.SECRET_KEY == first
    finally:
        monkeypatch.undo()
        importlib.reload(reloaded)


def test_first_forwarded_value_wins_over_spoofed_hops(github):
    """With an unknown number of hops, the outermost proxy's values decide."""

    proxied = app_module._FirstForwardedValue(app_module.app.wsgi_app)
    app_module.app.wsgi_app = proxied
    proxied_client = app_module.app.test_client()
    try:
        login = proxied_client.get(
            "/auth/github/login",
            base_url="http://10.0.0.2:8000",
            headers={
                "X-Forwarded-Proto": "https, http",
                "X-Forwarded-Host": "secguard.example, internal.cloudapp.net",
            },
        )
    finally:
        app_module.app.wsgi_app = proxied.app

    query = parse_qs(urlparse(login.headers["Location"]).query)
    assert query["redirect_uri"] == ["https://secguard.example/auth/github/callback"]


def test_signed_out_api_callers_see_no_applications(client, github, tmp_path):
    scans.save_application({"id": "url-scan", "name": "Shop", "platform": "Generic", "target_url": "https://shop.test"})

    assert client.get("/api/applications").get_json()["applications"] == []
    assert client.get("/api/applications/url-scan").status_code == 404
    assert client.get("/api/applications/url-scan/findings").status_code == 404

    sign_in(client)
    from backend.security import access_control
    access_control.grant_application("octo", "https://shop.test")

    assert [item["id"] for item in client.get("/api/applications").get_json()["applications"]] == ["url-scan"]


def test_responses_carry_security_headers(client):
    headers = client.get("/api/health").headers

    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"


def test_login_shows_the_sign_in_page_when_state_cannot_be_stored(client, github, monkeypatch, caplog):
    def broken_put(*args, **kwargs):
        raise OSError("read-only file system")

    monkeypatch.setattr(session_store, "put", broken_put)

    with caplog.at_level("ERROR", logger="secguard.auth"):
        response = client.get("/auth/github/login?next=/index.html")

    assert response.status_code == 503
    assert b"login" in response.data.lower()
    assert "Could not store the GitHub sign-in state" in caplog.text
    assert "read-only file system" in caplog.text


def test_callback_shows_the_sign_in_page_when_state_cannot_be_read(client, github, monkeypatch):
    def broken_pop(*args, **kwargs):
        raise OSError("database unreachable")

    monkeypatch.setattr(session_store, "pop", broken_pop)

    response = client.get("/auth/github/callback?state=abc&code=def")

    assert response.status_code == 503
    assert b"login" in response.data.lower()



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


def test_revoke_all_github_sessions_invalidates_every_session_and_audits(client, github):
    with client:
        sign_in(client)
        user = github_auth.current_user()
        session_store.put("user", "second-session", github_auth._encode(user))

        response = client.post("/auth/github/sessions/revoke-all")

        assert response.status_code == 200
        assert response.get_json()["revoked_sessions"] == 2
        assert github_auth.current_user() is None
        assert client.get("/api/auth/me").get_json()["authenticated"] is False
        events, total = audit.search({"action": "auth.github.sessions.revoke_all"}, limit=10)
        assert total == 1
        assert events[0]["actor"] == "github:1234567"
        assert events[0]["metadata"] == {"provider": "github", "subject_id": 1234567}


def test_revoke_all_github_sessions_requires_authenticated_subject(client):
    response = client.post("/auth/github/sessions/revoke-all")
    assert response.status_code == 401
