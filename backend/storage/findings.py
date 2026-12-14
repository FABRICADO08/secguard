from __future__ import annotations

from typing import Any

from backend.security.url_redaction import redact_sensitive_urls
from backend.storage import db
from backend.storage.scans import (
    application_directory,
    load_json,
    save_json,
)


def save_findings(
    application_id: str,
    findings: list[dict[str, Any]],
) -> None:
    findings = redact_sensitive_urls(findings)

    if db.use_database():
        db.save_findings(application_id, findings)
    else:
        path = application_directory(application_id) / "findings.json"
        save_json(
            path,
            {
                "application_id": application_id,
                "findings": findings,
            },
        )

    # Keep the lifecycle journal in the same durable workflow store as
    # analyst dispositions and external ticket references. Import lazily
    # to avoid a storage/portfolio import cycle during application startup.
    from backend.portfolio.finding_lifecycle import record_scan

    record_scan(application_id, findings)


def load_findings(
    application_id: str,
) -> list[dict[str, Any]]:
    if db.use_database():
        return redact_sensitive_urls(db.load_findings(application_id))

    path = application_directory(application_id) / "findings.json"
    if not path.exists():
        return []

    data = load_json(path)
    findings = data.get("findings", [])
    safe = redact_sensitive_urls(findings)
    if safe != findings:
        save_json(
            path,
            {"application_id": application_id, "findings": safe},
        )
    return safe



def load_findings_many(application_ids: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Load findings for multiple scans, batching Postgres reads when enabled."""
    identifiers = list(dict.fromkeys(str(item) for item in application_ids if item))
    if db.use_database():
        return {
            identifier: redact_sensitive_urls(items)
            for identifier, items in db.load_findings_many(identifiers).items()
        }
    return {identifier: load_findings(identifier) for identifier in identifiers}
