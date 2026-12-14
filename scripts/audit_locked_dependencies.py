#!/usr/bin/env python3
"""Audit hash-locked Python dependencies against OSV with expiring exceptions."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


class AuditError(RuntimeError):
    """The audit could not produce a trustworthy result."""


class AdvisoryServiceError(AuditError):
    """The vulnerability service was unavailable or returned invalid data."""


def canonical_package(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def _read_exception_payload(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AuditError(f"Cannot read dependency-audit exceptions: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise AuditError("Dependency-audit exceptions must use schema_version 1.")
    return payload


def _exception_fields(raw: Any, index: int) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise AuditError(f"Exception {index + 1} must be an object.")
    required = ("id", "package", "reason", "owner", "expires")
    item = {key: str(raw.get(key) or "").strip() for key in required}
    missing = [key for key, value in item.items() if not value]
    if missing:
        raise AuditError(
            f"Exception {index + 1} is missing required fields: {', '.join(missing)}."
        )
    if len(item["reason"]) < 10:
        raise AuditError(f"Exception {index + 1} reason must contain at least 10 characters.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{2,127}", item["id"]):
        raise AuditError(f"Exception {index + 1} has an invalid advisory identifier.")
    return item


def _validate_exception_entry(
    raw: Any, index: int, today: date, seen: set[tuple[str, str]]
) -> dict[str, str]:
    item = _exception_fields(raw, index)
    try:
        expiry = date.fromisoformat(item["expires"])
    except ValueError as exc:
        raise AuditError(f"Exception {index + 1} expiry must be YYYY-MM-DD.") from exc
    if expiry < today:
        raise AuditError(
            f"Exception {item['id']} for {item['package']} expired on {item['expires']}."
        )
    item["id"] = item["id"].upper()
    item["package"] = canonical_package(item["package"])
    key = (item["package"], item["id"])
    if key in seen:
        raise AuditError(f"Duplicate exception for {item['package']} / {item['id']}.")
    seen.add(key)
    return item


def load_exceptions(path: Path, today: date | None = None) -> list[dict[str, str]]:
    """Load and strictly validate advisory exceptions before any audit runs."""
    today = today or datetime.now(timezone.utc).date()
    payload = _read_exception_payload(path)
    entries = payload.get("exceptions")
    if not isinstance(entries, list):
        raise AuditError("Dependency-audit exceptions must contain an exceptions array.")
    seen: set[tuple[str, str]] = set()
    return [
        _validate_exception_entry(raw, index, today, seen)
        for index, raw in enumerate(entries)
    ]

def lookup_osv_record(advisory_id: str, timeout: int = 10) -> dict[str, Any]:
    """Fetch optional severity metadata; the pip-audit OSV query remains authoritative."""
    url = f"https://api.osv.dev/v1/vulns/{quote(advisory_id, safe='')}"
    request = Request(url, headers={"Accept": "application/json"})
    try:
        with urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _severity(vulnerability: dict[str, Any], lookup: Callable[[str], dict[str, Any]]) -> tuple[str, str, list[Any]]:
    direct = vulnerability.get("severity")
    if isinstance(direct, str) and direct.strip():
        return direct.strip().lower(), "pip-audit", []
    record = lookup(str(vulnerability.get("id") or ""))
    database_specific = record.get("database_specific")
    database_specific = database_specific if isinstance(database_specific, dict) else {}
    rating = database_specific.get("severity")
    if isinstance(rating, str) and rating.strip():
        return rating.strip().lower(), "OSV database_specific.severity", record.get("severity") or []
    return "unknown", "not-provided-by-advisory", record.get("severity") or []


def _pip_audit_command(lock_file: Path) -> list[str]:
    return [
        sys.executable,
        "-m",
        "pip_audit",
        "--format=json",
        "--no-deps",
        "--require-hashes",
        "--disable-pip",
        "--strict",
        "--timeout=30",
        "--vulnerability-service=pypi",
        "-r",
        str(lock_file),
    ]


def _execute_pip_audit(
    command: list[str],
    lock_file: Path,
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> subprocess.CompletedProcess[str]:
    try:
        return runner(
            command,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AdvisoryServiceError(f"Could not run pip-audit for {lock_file}: {exc}") from exc


def _parse_pip_audit_json(
    lock_file: Path, result: subprocess.CompletedProcess[str]
) -> dict[str, Any]:
    try:
        payload = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        detail = (result.stderr or result.stdout or "no diagnostic output").strip()[-1000:]
        raise AdvisoryServiceError(
            f"pip-audit did not return valid JSON for {lock_file}: {detail}"
        ) from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("dependencies"), list):
        raise AdvisoryServiceError(f"pip-audit returned an invalid JSON schema for {lock_file}.")
    if not payload["dependencies"]:
        raise AdvisoryServiceError(f"pip-audit audited zero dependencies in {lock_file}.")
    return payload


def _has_vulnerabilities(dependencies: list[Any]) -> bool:
    return any(
        isinstance(item, dict) and bool(item.get("vulns"))
        for item in dependencies
    )


def _validate_pip_audit_exit(
    lock_file: Path, result: subprocess.CompletedProcess[str], vulnerable: bool
) -> None:
    valid_exit = result.returncode in (0, 1)
    matches_result = (result.returncode == 1) == vulnerable
    if valid_exit and matches_result:
        return
    detail = (result.stderr or "").strip()[-1000:]
    raise AdvisoryServiceError(
        f"pip-audit failed closed for {lock_file} (exit {result.returncode}): {detail}"
    )


def _run_pip_audit(
    lock_file: Path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    command = _pip_audit_command(lock_file)
    result = _execute_pip_audit(command, lock_file, runner)
    payload = _parse_pip_audit_json(lock_file, result)
    _validate_pip_audit_exit(
        lock_file, result, _has_vulnerabilities(payload["dependencies"])
    )
    return payload

def _matching_exception(
    package: str, vulnerability: dict[str, Any], exceptions: list[dict[str, str]]
) -> dict[str, str] | None:
    identifiers = {
        str(vulnerability.get("id") or "").upper(),
        *(str(value).upper() for value in vulnerability.get("aliases", []) if value),
    }
    for exception in exceptions:
        if exception["package"] == canonical_package(package) and exception["id"] in identifiers:
            return exception
    return None


def _validated_dependency(
    dependency: Any, lock_file: str
) -> tuple[str, str, list[dict[str, Any]]]:
    if not isinstance(dependency, dict):
        raise AdvisoryServiceError(f"pip-audit returned a malformed dependency in {lock_file}.")
    name = str(dependency.get("name") or "").strip()
    version = str(dependency.get("version") or "").strip()
    vulnerabilities = dependency.get("vulns", [])
    if not name or not version or not isinstance(vulnerabilities, list):
        raise AdvisoryServiceError(f"pip-audit returned incomplete dependency data in {lock_file}.")
    return name, version, vulnerabilities


def _finding_from_vulnerability(
    name: str,
    version: str,
    vulnerability: Any,
    lock_file: str,
    exceptions: list[dict[str, str]],
    severity_lookup: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    if not isinstance(vulnerability, dict) or not vulnerability.get("id"):
        raise AdvisoryServiceError(f"pip-audit returned a malformed advisory in {lock_file}.")
    severity, severity_source, severity_vectors = _severity(vulnerability, severity_lookup)
    exception = _matching_exception(name, vulnerability, exceptions)
    fixed_versions = list(vulnerability.get("fix_versions") or [])
    remediation = (
        f"Upgrade {name} to one of: {', '.join(fixed_versions)}."
        if fixed_versions
        else f"No fixed release is listed; assess mitigation or replacement for {name}."
    )
    return {
        "lock_file": lock_file,
        "package": name,
        "installed_version": version,
        "advisory_id": str(vulnerability["id"]),
        "aliases": list(vulnerability.get("aliases") or []),
        "severity": severity,
        "severity_source": severity_source,
        "severity_vectors": severity_vectors,
        "fixed_versions": fixed_versions,
        "remediation": remediation,
        "description": str(vulnerability.get("description") or ""),
        "status": "accepted_exception" if exception else "vulnerable",
        "exception": exception,
    }


def _dependency_findings(
    dependency: Any,
    lock_file: str,
    exceptions: list[dict[str, str]],
    severity_lookup: Callable[[str], dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    name, version, vulnerabilities = _validated_dependency(dependency, lock_file)
    findings = [
        _finding_from_vulnerability(
            name, version, vulnerability, lock_file, exceptions, severity_lookup
        )
        for vulnerability in vulnerabilities
    ]
    return findings, 1


def findings_from_audit(
    payload: dict[str, Any],
    lock_file: str,
    exceptions: list[dict[str, str]],
    severity_lookup: Callable[[str], dict[str, Any]] = lookup_osv_record,
) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    dependency_count = 0
    for dependency in payload["dependencies"]:
        current, count = _dependency_findings(
            dependency, lock_file, exceptions, severity_lookup
        )
        findings.extend(current)
        dependency_count += count
    return findings, dependency_count

def _audit_one_lock(
    lock_file: Path,
    exceptions: list[dict[str, str]],
    runner: Callable[..., subprocess.CompletedProcess[str]],
    severity_lookup: Callable[[str], dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    payload = _run_pip_audit(lock_file, runner=runner)
    findings, dependency_count = findings_from_audit(
        payload, str(lock_file), exceptions, severity_lookup=severity_lookup
    )
    result = {
        "lock_file": str(lock_file),
        "dependencies_audited": dependency_count,
        "vulnerabilities_found": len(findings),
    }
    return result, findings


def _unused_exceptions(
    exceptions: list[dict[str, str]], accepted: list[dict[str, Any]]
) -> list[dict[str, str]]:
    matched = {
        (item["exception"]["package"], item["exception"]["id"])
        for item in accepted
        if item.get("exception")
    }
    return [
        item for item in exceptions
        if (item["package"], item["id"]) not in matched
    ]


def _build_audit_report(
    lock_results: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    exceptions: list[dict[str, str]],
) -> dict[str, Any]:
    active = [item for item in findings if item["status"] == "vulnerable"]
    accepted = [item for item in findings if item["status"] == "accepted_exception"]
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "advisory_service": "PyPI (Python Packaging Advisory Database)",
        "status": "failed" if active else "passed",
        "locks": lock_results,
        "dependency_count": sum(item["dependencies_audited"] for item in lock_results),
        "vulnerability_count": len(findings),
        "unexcepted_vulnerability_count": len(active),
        "accepted_exception_count": len(accepted),
        "findings": findings,
        "unused_exceptions": _unused_exceptions(exceptions, accepted),
    }


def run_audit(
    lock_files: list[Path],
    exceptions: list[dict[str, str]],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    severity_lookup: Callable[[str], dict[str, Any]] = lookup_osv_record,
) -> dict[str, Any]:
    lock_results: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    for lock_file in lock_files:
        result, findings = _audit_one_lock(
            lock_file, exceptions, runner, severity_lookup
        )
        lock_results.append(result)
        all_findings.extend(findings)
    return _build_audit_report(lock_results, all_findings, exceptions)

def _write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", action="append", required=True, type=Path)
    parser.add_argument("--exceptions", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        exceptions = load_exceptions(args.exceptions)
        report = run_audit(args.lock, exceptions)
    except AuditError as exc:
        _write_report(
            args.output,
            {
                "schema_version": 1,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "status": "error",
                "error": str(exc),
                "findings": [],
            },
        )
        print(f"Dependency audit failed closed: {exc}", file=sys.stderr)
        return 2
    _write_report(args.output, report)
    for lock in report["locks"]:
        print(
            f"{lock['lock_file']}: {lock['dependencies_audited']} dependencies, "
            f"{lock['vulnerabilities_found']} advisories"
        )
    print(
        f"Dependency audit: {report['unexcepted_vulnerability_count']} unexcepted, "
        f"{report['accepted_exception_count']} accepted, "
        f"{report['dependency_count']} dependencies."
    )
    return 1 if report["unexcepted_vulnerability_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
