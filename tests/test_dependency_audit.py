import json
import subprocess
from datetime import date
from pathlib import Path

import pytest

from scripts import audit_locked_dependencies as audit


ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = {
    "dependencies": [
        {
            "name": "Flask",
            "version": "0.5",
            "vulns": [
                {
                    "id": "PYSEC-2019-179",
                    "fix_versions": ["1.0"],
                    "aliases": ["CVE-2019-1010083", "GHSA-5wv5-4vpf-pj6m"],
                    "description": "Flask before 1.0 has an input validation vulnerability.",
                }
            ],
        }
    ],
    "fixes": [],
}
FIXED = {
    "dependencies": [{"name": "Flask", "version": "3.1.3", "vulns": []}],
    "fixes": [],
}


def _exception_file(tmp_path, entries):
    path = tmp_path / "exceptions.json"
    path.write_text(
        json.dumps({"schema_version": 1, "exceptions": entries}),
        encoding="utf-8",
    )
    return path


def _exception(expiry="2027-01-31"):
    return {
        "id": "PYSEC-2019-179",
        "package": "Flask",
        "reason": "Accepted only while a compatible upstream fix is evaluated.",
        "owner": "SecGuard security team",
        "expires": expiry,
    }


def _main(monkeypatch, tmp_path, payload, exceptions=None):
    monkeypatch.setattr(
        audit,
        "_run_pip_audit",
        lambda lock_file, runner=subprocess.run: payload,
    )
    exception_path = _exception_file(tmp_path, exceptions or [])
    output = tmp_path / "audit.json"
    result = audit.main([
        "--lock", str(ROOT / "tests/fixtures/dependency-audit/vulnerable-requirements.txt"),
        "--exceptions", str(exception_path),
        "--output", str(output),
    ])
    return result, json.loads(output.read_text(encoding="utf-8"))


def test_known_vulnerable_pinned_dependency_fails_the_gate(monkeypatch, tmp_path):
    fixture = ROOT / "tests/fixtures/dependency-audit/vulnerable-requirements.txt"
    assert fixture.read_text(encoding="utf-8").strip() == "Flask==0.5"

    code, report = _main(monkeypatch, tmp_path, VULNERABLE)

    assert code == 1
    assert report["status"] == "failed"
    assert report["findings"][0]["advisory_id"] == "PYSEC-2019-179"
    assert report["findings"][0]["installed_version"] == "0.5"
    assert report["findings"][0]["fixed_versions"] == ["1.0"]


def test_fixed_dependency_passes_the_gate(monkeypatch, tmp_path):
    fixture = ROOT / "tests/fixtures/dependency-audit/fixed-requirements.txt"
    assert fixture.read_text(encoding="utf-8").strip() == "Flask==3.1.3"
    monkeypatch.setattr(
        audit,
        "_run_pip_audit",
        lambda lock_file, runner=subprocess.run: FIXED,
    )
    exceptions = _exception_file(tmp_path, [])
    output = tmp_path / "audit.json"

    code = audit.main([
        "--lock", str(fixture),
        "--exceptions", str(exceptions),
        "--output", str(output),
    ])

    assert code == 0
    assert json.loads(output.read_text(encoding="utf-8"))["vulnerability_count"] == 0


def test_valid_expiring_exception_is_visible_but_does_not_fail(monkeypatch, tmp_path):
    code, report = _main(monkeypatch, tmp_path, VULNERABLE, [_exception()])

    assert code == 0
    assert report["status"] == "passed"
    assert report["accepted_exception_count"] == 1
    finding = report["findings"][0]
    assert finding["status"] == "accepted_exception"
    assert finding["exception"]["owner"] == "SecGuard security team"
    assert finding["exception"]["expires"] == "2027-01-31"


def test_expired_exception_fails_even_when_no_matching_finding_exists(tmp_path):
    path = _exception_file(tmp_path, [_exception("2026-12-09")])

    with pytest.raises(audit.AuditError, match="expired"):
        audit.load_exceptions(path, today=date(2026, 12, 10))


def test_exception_requires_identifier_reason_owner_and_expiry(tmp_path):
    incomplete = _exception()
    incomplete.pop("owner")
    path = _exception_file(tmp_path, [incomplete])

    with pytest.raises(audit.AuditError, match="owner"):
        audit.load_exceptions(path, today=date(2026, 12, 10))


def test_exception_matches_primary_id_or_alias_and_exact_package():
    exceptions = [audit.load_exceptions(
        _exception_file(Path("/tmp") if False else Path("."), []),
        today=date(2026, 12, 10),
    )] if False else [_exception()]
    assert audit._matching_exception("flask", VULNERABLE["dependencies"][0]["vulns"][0], [
        {**_exception(), "package": "flask", "id": "CVE-2019-1010083"}
    ]) is not None
    assert audit._matching_exception("other-package", VULNERABLE["dependencies"][0]["vulns"][0], exceptions) is None


def test_severity_and_advisory_remediation_are_preserved():
    findings, count = audit.findings_from_audit(
        VULNERABLE,
        "requirements.lock",
        [],
        severity_lookup=lambda _: {"database_specific": {"severity": "HIGH"}},
    )

    assert count == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["severity_source"] == "OSV database_specific.severity"
    assert findings[0]["remediation"] == "Upgrade Flask to one of: 1.0."


def test_missing_advisory_severity_is_explicitly_unknown():
    findings, _ = audit.findings_from_audit(VULNERABLE, "requirements.lock", [], severity_lookup=lambda _: {})

    assert findings[0]["severity"] == "unknown"
    assert findings[0]["severity_source"] == "not-provided-by-advisory"


def test_unavailable_advisory_service_fails_closed(monkeypatch, tmp_path):
    def unavailable(lock_file, runner=subprocess.run):
        raise audit.AdvisoryServiceError("Could not connect to OSV's vulnerability feed")

    monkeypatch.setattr(audit, "_run_pip_audit", unavailable)
    exception_path = _exception_file(tmp_path, [])
    output = tmp_path / "audit.json"

    code = audit.main([
        "--lock", str(ROOT / "requirements.lock"),
        "--exceptions", str(exception_path),
        "--output", str(output),
    ])

    report = json.loads(output.read_text(encoding="utf-8"))
    assert code == 2
    assert report["status"] == "error"
    assert "Could not connect to OSV" in report["error"]


def test_pip_audit_invalid_json_is_treated_as_service_failure(tmp_path):
    def invalid_runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 2, stdout="", stderr="OSV unavailable")

    with pytest.raises(audit.AdvisoryServiceError, match="valid JSON"):
        audit._run_pip_audit(tmp_path / "requirements.lock", runner=invalid_runner)


def test_audit_requires_a_nonempty_dependency_inventory(tmp_path):
    def empty_runner(command, **kwargs):
        return subprocess.CompletedProcess(
            command, 0, stdout=json.dumps({"dependencies": [], "fixes": []}), stderr=""
        )

    with pytest.raises(audit.AdvisoryServiceError, match="zero dependencies"):
        audit._run_pip_audit(tmp_path / "requirements.lock", runner=empty_runner)
