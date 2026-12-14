"""Malformed JSON request bodies fail with controlled client errors."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from backend.config import settings


INVALID_JSON_ROOTS = ("[]", '"text"', "42", "null", "{")


@pytest.mark.parametrize("body", INVALID_JSON_ROOTS)
@pytest.mark.parametrize(
    ("method", "path"),
    (
        ("POST", "/api/discover"),
        ("POST", "/api/repositories/register"),
        ("PUT", "/api/repositories/acme/widget/name"),
        ("POST", "/api/tickets/github/webhook"),
    ),
)
def test_routes_reject_non_object_json_roots(client, monkeypatch, method, path, body):
    monkeypatch.setattr("backend.security.auth.request_is_authorized", lambda scope="admin": True)
    monkeypatch.setattr("backend.security.rate_limit._check", lambda key: None)

    headers = {"Content-Type": "application/json"}
    if path == "/api/tickets/github/webhook":
        secret = "test-webhook-secret"
        monkeypatch.setattr(settings, "TICKET_WEBHOOK_SECRET", secret)
        signature = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
        headers.update(
            {
                "X-GitHub-Event": "issues",
                "X-Hub-Signature-256": f"sha256={signature}",
            }
        )

    response = client.open(path, method=method, data=body, headers=headers)

    assert response.status_code == 400
    assert response.get_json()["success"] is False
    assert "JSON object" in response.get_json()["error"]
