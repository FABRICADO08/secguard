"""URL secret rejection and storage redaction regressions."""

from __future__ import annotations

import json

import pytest

from backend.discovery.fingerprint import validate_url
from backend.security.url_redaction import redact_sensitive_urls, redact_url
from backend.storage import db, findings as findings_storage, scans


def test_validate_url_rejects_user_info_credentials():
    with pytest.raises(ValueError, match="username or password"):
        validate_url("https://scanner-user:scanner-password@example.test/app")


def test_redact_url_removes_user_info_sensitive_query_and_fragment():
    value = "https://user:pass@example.test/path?access_token=secret&view=full#private"
    assert redact_url(value) == (
        "https://example.test/path?access_token=%5BREDACTED%5D&view=full"
    )


def test_redact_sensitive_urls_walks_nested_data_and_embedded_text():
    payload = {
        "requested_url": "https://example.test/?api_key=abc123&mode=scan",
        "evidence": [
            "Redirected to https://example.test/callback?client_secret=topsecret.",
            {"url": "https://example.test/?X-Amz-Signature=signature-value"},
        ],
    }

    safe = redact_sensitive_urls(payload)
    encoded = json.dumps(safe)

    assert "abc123" not in encoded
    assert "topsecret" not in encoded
    assert "signature-value" not in encoded
    assert "mode=scan" in encoded


def test_file_storage_redacts_new_and_legacy_application_and_finding_records(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(db, "_override", False)
    monkeypatch.setattr(scans, "APPLICATIONS_DIR", tmp_path / "applications")
    application = {
        "id": "legacy-app",
        "name": "https://example.test/?token=old-secret",
        "requested_url": "https://example.test/?access_token=old-secret",
        "final_url": "https://example.test/?api_key=old-key",
        "security": {"findings": [{"evidence": {"url": "https://example.test/?password=pw"}}]},
    }

    scans.save_application(application)
    app_path = scans.APPLICATIONS_DIR / "legacy-app" / "application.json"
    stored = json.loads(app_path.read_text(encoding="utf-8"))
    assert "old-secret" not in json.dumps(stored)
    assert "old-key" not in json.dumps(stored)
    assert "pw" not in json.dumps(stored)

    # Simulate a legacy record written before the storage-boundary scrub.
    app_path.write_text(json.dumps(application), encoding="utf-8")
    loaded = scans.load_application("legacy-app")
    assert "old-secret" not in json.dumps(loaded)
    assert "old-secret" not in app_path.read_text(encoding="utf-8")

    findings = [{"id": "f1", "evidence": {"url": "https://example.test/?token=finding-secret"}}]
    findings_storage.save_findings("legacy-app", findings)
    finding_path = scans.APPLICATIONS_DIR / "legacy-app" / "findings.json"
    assert "finding-secret" not in finding_path.read_text(encoding="utf-8")

    finding_path.write_text(json.dumps({"application_id": "legacy-app", "findings": findings}), encoding="utf-8")
    loaded_findings = findings_storage.load_findings("legacy-app")
    assert "finding-secret" not in json.dumps(loaded_findings)
    assert "finding-secret" not in finding_path.read_text(encoding="utf-8")


def test_postgres_storage_redacts_application_summaries_and_findings(fake_db):
    application = {
        "id": "secret-app",
        "name": "Customer",
        "requested_url": "https://example.test/?access_token=database-secret",
        "final_url": "https://example.test/?signature=database-signature",
        "updated_at": "2026-12-06T00:00:00Z",
    }
    scans.save_application(application)

    stored = fake_db.tables["applications"]["secret-app"]
    assert "database-secret" not in json.dumps(stored)
    assert "database-signature" not in json.dumps(stored)

    summary = next(item for item in scans.list_applications() if item["id"] == "secret-app")
    assert "database-secret" not in json.dumps(summary)

    findings_storage.save_findings(
        "secret-app",
        [{"id": "f1", "evidence": {"url": "https://example.test/?token=pg-secret"}}],
    )
    assert "pg-secret" not in json.dumps(fake_db.tables["findings"]["secret-app"])
    assert "pg-secret" not in json.dumps(findings_storage.load_findings("secret-app"))
