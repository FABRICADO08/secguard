from backend.security import github_oidc


class _Key:
    key = "public-key"


class _JwkClient:
    def get_signing_key_from_jwt(self, token):
        assert token == "signed-token"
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

    assert github_oidc.verify_request("signed-token", "https://secguard.example")["repository"] == "Acme/Portal"


def test_oidc_rejects_unregistered_repository(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, **kwargs: _claims())
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: False)

    assert github_oidc.verify_request("signed-token", "https://secguard.example") is None


def test_oidc_rejects_non_main_or_untrusted_trigger(monkeypatch):
    monkeypatch.setattr(github_oidc, "_jwk_client", lambda: _JwkClient())
    monkeypatch.setattr(github_oidc, "_trusted", lambda repository: True)

    for claims in (
        _claims(ref="refs/heads/develop"),
        _claims(event_name="push"),
        _claims(workflow_ref="Acme/Portal/.github/workflows/other.yml@refs/heads/main"),
    ):
        monkeypatch.setattr(github_oidc.jwt, "decode", lambda *args, value=claims, **kwargs: value)
        assert github_oidc.verify_request("signed-token", "https://secguard.example") is None
