# Evidence package export

Each application has an authenticated, application-scoped evidence export at `GET /api/applications/{application_id}/evidence.zip`. Optional `from` and `to` query parameters accept ISO-8601 timestamps and bound the audit-event window.

The ZIP contains:
- `evidence.json`: schema-versioned system identity, available scan provenance, summary metrics, current objective outcomes, finding metadata and scoped audit events.
- `manifest.json`: generation timestamp, system identifier, evidence file size and SHA-256 checksum.

The export intentionally excludes source-code snippets, raw finding locations, credentials, request bodies, audit IP addresses and arbitrary audit metadata. The endpoint only exports an application visible to the signed-in GitHub user when GitHub sign-in is enabled. The ZIP checksum detects accidental modification; it is not a digital signature and does not establish legal certification.

Audit events are selected by application identifier in the audit target and optional time window. The export is capped at the latest 1,000 matching events. Operators requiring a complete audit history must also use the separately access-controlled audit export.
