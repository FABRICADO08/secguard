from backend.security import github_oidc

JWT = "abc.def.ghi"


class _Key:
    key = "public-key"


class _JwkClient:
    def get_signing_key_from_jwt(self, token):
        assert token == JWT
        return _Key()


def _claims(**overrides):
    claims = {
        "repository": "Acme/Portal",
        "ref": "refs/heads/main",
        "event_name": "schedule",
        "workflow_ref": "Acme/Portal/.github/workflows/secguard.yml@refs/heads/main",
    }
    claims.update(overrides)
    return claims


def test_oidc_accepts_registered_main_schedule(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, **kwargs: _claims())
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: repository == "acme/portal")

    assert github_oidc.verify_request(JWT, "https://secguard.example")["repository"] == "Acme/Portal"


def test_oidc_rejects_unregistered_repository(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, **kwargs: _claims())
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: False)

    assert github_oidc.verify_request(JWT, "https://secguard.example") is None


def test_oidc_rejects_non_main_or_untrusted_trigger(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: True)

    for claims in (
        _claims(ref="refs/heads/develop"),
        _claims(event_name="push"),
        _claims(workflow_ref="Acme/Portal/.github/workflows/other.yml@refs/heads/main"),
    ):
        monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, value=claims, **kwargs: value)
        assert github_oidc.verify_request(JWT, "https://secguard.example") is None


def test_oidc_enforces_signature_algorithm_issuer_audience_and_required_claims(monkeypatch):
    captured = {}
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: True)

    def decode(token, key, **kwargs):
        captured.update(kwargs)
        return _claims()

    monkeypatch.setattr(github_oidc.jwt, "decode", decode)
    assert github_oidc.verify_request(JWT, "https://secguard.example")

    assert captured["algorithms"] == ["RS256"]
    assert captured["audience"] == "https://secguard.example"
    assert captured["issuer"] == github_oidc.ISSUER
    assert set(captured["options"]["require"]) == {
        "exp", "iat", "iss", "aud", "repository", "ref", "event_name", "workflow_ref"
    }


def test_oidc_rejects_invalid_signature_or_claim_validation(monkeypatch):
    import jwt

    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(
        github_oidc.jwt,
        "decode",
        lambda *args, **kwargs: (_ for _ in ()).throw(jwt.InvalidTokenError("invalid signature")),
    )
    assert github_oidc.verify_request(JWT, "https://secguard.example") is None


def test_bearer_validation_rejects_missing_empty_and_api_key_tokens(monkeypatch):
    from flask import Flask

    calls = []
    monkeypatch.setattr(
        github_oidc, "verify_request",
        lambda token, audience: calls.append((token, audience)) or {"repository": "Acme/Portal"},
    )
    app = Flask(__name__)

    with app.test_request_context("/", base_url="https://secguard.example"):
        assert github_oidc.request_is_trusted_scan() is False

    with app.test_request_context("/", base_url="https://secguard.example", headers={"Authorization": "Basic abc"}):
        assert github_oidc.request_is_trusted_scan() is False

    with app.test_request_context("/", base_url="https://secguard.example", headers={"Authorization": "Bearer " }):
        assert github_oidc.request_is_trusted_scan() is False

    with app.test_request_context("/", base_url="https://secguard.example", headers={"Authorization": "Bearer sgk_test"}):
        assert github_oidc.request_is_trusted_scan() is False

    with app.test_request_context("/", base_url="https://secguard.example", headers={"Authorization": f"Bearer {JWT}"}):
        assert github_oidc.request_is_trusted_scan() is True

    assert calls == [(JWT, "https://secguard.example")]


def test_scan_authorization_accepts_a_verified_github_oidc_identity(monkeypatch):
    from flask import Flask
    from backend.security import auth

    monkeypatch.setattr(github_oidc, "request_is_trusted_scan", lambda: True)
    app = Flask(__name__)
    with app.test_request_context(
        "/api/repository/scans",
        base_url="https://secguard.example",
        headers={"Authorization": "Bearer verified-oidc-token"},
    ):
        assert auth.request_is_authorized(auth.SCAN)


def test_repository_report_upload_accepts_trusted_oidc_without_api_token(client, tmp_path, monkeypatch):
    from backend.repository.scanner import scan_repository

    monkeypatch.setattr(github_oidc, "request_is_trusted_scan", lambda: True)
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("def main():\n    return 1\n")
    report = scan_repository(root, {"name": "acme/portal", "provider": "github"})

    response = client.post(
        "/api/repository/scans",
        json=report,
        headers={"Authorization": "Bearer verified-oidc-token"},
        environ_overrides={"REMOTE_ADDR": "203.0.113.10"},
    )
    assert response.status_code == 201, response.get_json()


def test_repository_report_upload_rejects_untrusted_oidc(client, monkeypatch):
    from backend.config import settings

    monkeypatch.setattr(github_oidc, "request_is_trusted_scan", lambda: False)
    monkeypatch.setattr(settings, "API_TOKEN", "")
    response = client.post(
        "/api/repository/scans",
        json={"schema": "secguard.repository-report/1"},
        headers={"Authorization": "Bearer invalid-token"},
        environ_overrides={"REMOTE_ADDR": "203.0.113.10"},
    )
    assert response.status_code == 401


def test_oidc_accepts_registered_non_main_default_branch(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(
        github_oidc.jwt,
        "decode",
        lambda *args, **kwargs: _claims(
            ref="refs/heads/trunk",
            workflow_ref="Acme/Portal/.github/workflows/secguard.yml@refs/heads/trunk",
        ),
    )
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: repository == "acme/portal")
    monkeypatch.setattr(github_oidc, "_default_branch", lambda repository: "trunk")

    assert github_oidc.verify_request(JWT, "https://secguard.example")["ref"] == "refs/heads/trunk"


def test_oidc_rejects_main_when_registered_default_branch_is_trunk(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, **kwargs: _claims())
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: True)
    monkeypatch.setattr(github_oidc, "_default_branch", lambda repository: "trunk")

    assert github_oidc.verify_request(JWT, "https://secguard.example") is None


def test_repository_trust_persists_and_removes_default_branch(monkeypatch):
    state = {}
    monkeypatch.setattr(github_oidc.portfolio_settings, "load", lambda document: dict(state))
    monkeypatch.setattr(github_oidc.portfolio_settings, "save", lambda document, value: state.update(value))

    github_oidc.trust_repository("Acme/Portal", "ane", "trunk")
    assert state["default_branches"]["acme/portal"] == "trunk"
    assert state["repositories"]["acme/portal"] == ["ane"]

    github_oidc.untrust_repository("Acme/Portal", "ane")
    assert "acme/portal" not in state["repositories"]
    assert "acme/portal" not in state["default_branches"]
