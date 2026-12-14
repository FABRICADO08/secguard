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
        _claims(event_name="pull_request", ref="refs/pull/12/merge"),
        _claims(workflow_ref="Acme/Portal/.github/workflows/other.yml@refs/heads/main"),
    ):
        monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, value=claims, **kwargs: value)
        assert github_oidc.verify_request(JWT, "https://secguard.example") is None



def test_oidc_accepts_registered_non_main_default_branch(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc, "_default_branch", lambda repository: "master")
    claims = _claims(ref="refs/heads/master", workflow_ref="Acme/Portal/.github/workflows/secguard.yml@refs/heads/master")
    monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, **kwargs: claims)
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: repository == "acme/portal")
    assert github_oidc.verify_request(JWT, "https://secguard.example")["ref"] == "refs/heads/master"


def test_oidc_rejects_workflow_ref_branch_mismatch(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc, "_default_branch", lambda repository: "master")
    claims = _claims(ref="refs/heads/master", workflow_ref="Acme/Portal/.github/workflows/secguard.yml@refs/heads/main")
    monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, **kwargs: claims)
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: True)
    assert github_oidc.verify_request(JWT, "https://secguard.example") is None


def test_oidc_accepts_registered_push_to_main(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, **kwargs: _claims(event_name="push"))
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: repository == "acme/portal")

    assert github_oidc.verify_request(JWT, "https://secguard.example")["event_name"] == "push"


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
    assert captured["audience"] == [github_oidc.AUDIENCE, "https://secguard.example"]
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


def test_request_claims_exposes_verified_claims_for_failure_notifications(monkeypatch):
    from flask import Flask

    claims = _claims(run_id="123", run_attempt="2", run_number="9")
    monkeypatch.setattr(github_oidc, "verify_request", lambda token, audience: claims)
    app = Flask(__name__)

    with app.test_request_context(
        "/api/notifications/scan-failure",
        base_url="https://secguard.example",
        headers={"Authorization": f"Bearer {JWT}"},
    ):
        assert github_oidc.request_claims() == claims




def test_untrusted_github_workflow_gets_registration_guidance(client, monkeypatch):
    from backend.config import settings

    monkeypatch.setattr(github_oidc, "request_is_trusted_scan", lambda: False)
    monkeypatch.setattr(settings, "API_TOKEN", "")
    response = client.post(
        "/api/repository/scans",
        json={"schema": "secguard.repository-report/1"},
        headers={"Authorization": "Bearer untrusted-github-oidc-token"},
        environ_overrides={"REMOTE_ADDR": "203.0.113.10"},
    )

    assert response.status_code == 401
    assert response.get_json()["code"] == "scan_identity_not_trusted"
    assert "Register this exact repository" in response.get_json()["error"]



def test_oidc_diagnostic_identifies_unregistered_repository(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, **kwargs: _claims())
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: False)

    claims, reason = github_oidc.verify_request_diagnostic(JWT, "https://secguard.example")

    assert claims is None
    assert reason == "repository_not_registered"


def test_oidc_diagnostic_identifies_audience_mismatch(monkeypatch):
    import jwt

    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(
        github_oidc.jwt,
        "decode",
        lambda *args, **kwargs: (_ for _ in ()).throw(jwt.InvalidAudienceError("bad audience")),
    )

    claims, reason = github_oidc.verify_request_diagnostic(JWT, "https://secguard.example")

    assert claims is None
    assert reason == "oidc_audience_mismatch"


def test_request_claims_exposes_only_safe_rejection_reason(monkeypatch):
    from flask import Flask, g

    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, **kwargs: _claims())
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: False)
    app = Flask(__name__)

    with app.test_request_context("/", headers={"Authorization": f"Bearer {JWT}"}):
        assert github_oidc.request_is_trusted_scan() is False
        assert g.github_oidc_rejection_reason == "repository_not_registered"


def test_scan_guard_returns_specific_safe_oidc_rejection(monkeypatch):
    from flask import Flask, g
    from backend.security import auth

    monkeypatch.setattr(auth, "request_is_authorized", lambda scope: False)
    app = Flask(__name__)
    with app.test_request_context("/", headers={"Authorization": "Bearer untrusted-oidc-token"}):
        g.github_oidc_rejection_reason = "repository_not_registered"

        @auth.require_scope(auth.SCAN)
        def protected():
            return "ok"

        response, status = protected()
        assert status == 401
        assert response.get_json()["code"] == "repository_not_registered"
        assert "not registered" in response.get_json()["error"]


def test_oidc_accepts_registered_workflow_run_after_deployment(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(
        github_oidc.jwt,
        "decode",
        lambda *args, **kwargs: _claims(event_name="workflow_run"),
    )
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: repository == "acme/portal")

    claims = github_oidc.verify_request(JWT, "https://secguard.example")
    assert claims["event_name"] == "workflow_run"


def test_oidc_rejects_workflow_run_from_unapproved_workflow(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(
        github_oidc.jwt,
        "decode",
        lambda *args, **kwargs: _claims(
            event_name="workflow_run",
            workflow_ref="Acme/Portal/.github/workflows/unapproved.yml@refs/heads/main",
        ),
    )
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: repository == "acme/portal")

    assert github_oidc.verify_request(JWT, "https://secguard.example") is None
