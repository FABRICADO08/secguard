# Audit event matrix

The audit trail records security- and business-significant HTTP outcomes after the route has completed. The route endpoint is mapped to a stable action name; unknown state-changing endpoints use the endpoint and HTTP method as a deterministic fallback.

| Workflow | Action identifiers | Target | Outcomes recorded |
| --- | --- | --- | --- |
| GitHub authentication callback | `authentication.github.callback` | authentication session | success, denied or failure |
| URL discovery / scan | `scan.url.execute` | route endpoint or application | success, denied or failure |
| Repository scan ingest / manual scan | `scan.repository.ingest`, `scan.repository.execute` | repository owner/name | success, denied or failure |
| Application registration, rename and removal | `application.repository.register`, `application.rename`, `application.delete` | application/repository ID | success, denied or failure |
| Finding disposition / workflow change | `finding.workflow.update` | application and finding ID | success, denied or failure |
| Portfolio policy and team changes | `policy.objectives.update`, `portfolio.teams.update` | portfolio | success, denied or failure |
| API key lifecycle | `integration.api_key.create`, `integration.api_key.revoke` | API key ID | success, denied or failure |
| Ticket/integration operations | `integration.ticket.create`, `integration.tickets.sync`, `integration.github_webhook.receive` | finding/application or integration | success, denied or failure |
| Retention operation | `retention.prune` | scan retention | success, denied or failure |
| Audit search/export | `audit.search`, `audit.export.json`, `audit.export.csv` | audit-log | success, denied or failure |
| Privacy legal holds and deletion register | `privacy.legal_hold.create`, `privacy.legal_hold.release`, `privacy.deletion_register.export` | application, legal-hold ID or deletion register | success, denied or failure |

## Event schema

Each event uses schema `secguard.audit.v1` and contains:

- `at`: UTC epoch timestamp
- `actor`: GitHub login, API-key ID, deployment API token, local operator or anonymous caller; never the credential itself
- `action`: stable workflow action identifier
- `target`: application, repository, finding, key, portfolio or audit-log identifier
- `method`, `path`, `status` and `outcome`; client IP addresses are deliberately excluded
- `request_id`: the same validated `X-Request-ID` returned in the HTTP response
- `metadata`: allow-listed route metadata (Flask endpoint plus safe before/after status, owner and due-date fields for finding workflow changes)

Outcome is `success` for responses below 400, `denied` for 401/403 and `failure` for other 4xx/5xx responses. Both successful and refused actions are retained.

## Redaction rules

Audit events never store request bodies, query strings, authorization headers, API key values, GitHub tokens, webhook secrets, raw scanner evidence or arbitrary exception messages. API keys are represented only by their non-secret key ID. Unmatched paths are stored as `(no matching route)` so caller-supplied path strings cannot smuggle credentials into the audit record. Only route endpoint metadata is included; extend this allow-list deliberately and add a redaction regression test for any new field.

## Integrity, access and export

- Postgres installs row-level UPDATE/DELETE and statement-level TRUNCATE triggers that reject ordinary mutation. The file backend only appends JSONL records through the application.
- Audit search and export require administrator authorization (deployment token, admin-scoped API key or trusted loopback). Scan-only keys cannot read the audit trail.
- `GET /api/audit` and `GET /api/audit.json` support ISO-8601 `from`/`to`, partial `actor`, `action`, `target` and `outcome` filters, plus bounded `limit` and `offset` pagination.
- JSON exports contain the schema identifier, generation time, filters, pagination totals and a SHA-256 digest of the canonical returned event array.
- CSV exports carry the same schema, generation-time, total and SHA-256 digest in `X-SecGuard-Audit-*` response headers. Spreadsheet formula prefixes are neutralized in exported cells.
- Export/search requests are themselves audited after the response is built; they appear in subsequent reads/exports.
- Audit retention follows the approved operational retention schedule. Do not purge audit history through application routes; use the separately controlled retention and legal-hold process.

## Tests

`tests/test_audit_log.py` covers route event coverage, denied outcomes, correlation IDs, request-body/query redaction, authorization, filter/pagination behaviour, CSV formula neutralization, JSON/CSV integrity metadata, export self-auditing, file corruption handling and Postgres append semantics. The Postgres restore drill also verifies that audit protections survive a dump/restore.
