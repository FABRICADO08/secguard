import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime

from backend.reports.evidence import build_evidence_package


def test_evidence_package_has_manifest_checksum_and_minimises_sensitive_fields():
    application = {
        "id": "system-123",
        "name": "Customer Portal",
        "platform": "Repository",
        "repository": {"scan": {"id": "scan-1", "status": "completed", "commit_sha": "abc123"}},
        "security": {"severity_counts": {"critical": 1, "high": 2}},
        "maintainability": {"rating": 4.2},
    }
    findings = [{
        "id": "finding-1",
        "rule_id": "SQL-001",
        "severity": "high",
        "title": "password=super-secret-value",
        "location": "src/private.py:12",
        "evidence": {"snippet": "token=private-token"},
        "workflow": {"status": "open"},
    }]
    audit_events = [{
        "at": 1,
        "actor": "github:reviewer",
        "action": "finding.workflow.update",
        "target": "application:system-123",
        "method": "PATCH",
        "path": "/api/applications/system-123/findings",
        "status": 200,
        "outcome": "success",
        "request_id": "request-123",
        "address": "192.0.2.1",
        "metadata": {"secret": "never-export"},
    }]
    package = build_evidence_package(
        application, findings, audit_events, {"max_critical": 0},
        generated_at=datetime(2026, 12, 14, tzinfo=UTC),
    )
    with zipfile.ZipFile(io.BytesIO(package)) as archive:
        evidence_bytes = archive.read("evidence.json")
        manifest = json.loads(archive.read("manifest.json"))
    evidence = json.loads(evidence_bytes)
    assert manifest["files"]["evidence.json"]["sha256"] == hashlib.sha256(evidence_bytes).hexdigest()
    assert evidence["schema_version"] == "secguard.evidence.v1"
    assert evidence["system"]["id"] == "system-123"
    assert evidence["scan_provenance"]["commit_sha"] == "abc123"
    assert evidence["policy_outcomes"]["results"][0]["met"] is False
    assert evidence["findings"][0]["rule_id"] == "SQL-001"
    assert "super-secret-value" not in evidence_bytes.decode()
    assert "private-token" not in evidence_bytes.decode()
    assert "src/private.py" not in evidence_bytes.decode()
    assert "192.0.2.1" not in evidence_bytes.decode()
    assert "never-export" not in evidence_bytes.decode()
