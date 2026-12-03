# Audit event coverage matrix

Audit records are emitted by the Flask after-request hook for every state-changing HTTP request (POST, PUT, PATCH, DELETE) and the GitHub OAuth callback. The endpoint name is the action identifier; the canonical path is the target. Denied and failed writes are retained with an outcome classification. Request bodies, query strings, authorization headers, credentials, raw scanner evidence and client IP addresses are not copied into audit events.

| Critical workflow | Event/action source | Target | Outcomes captured |
| --- | --- | --- | --- |
| GitHub sign-in callback | auth.github_callback | /auth/github/callback | success / denied / failure |
| Application registration, update and deletion | matched application route endpoint | application API path | success / denied / failure |
| Manual and scheduled scan start | matched scan route endpoint | scan API path | success / denied / failure |
| Finding disposition and ownership changes | finding workflow route endpoint | finding workflow API path | success / denied / failure |
| Team and objective changes | team/objective route endpoint | team/objective API path | success / denied / failure |
| Integration and ticket configuration | matched integration route endpoint | integration API path | success / denied / failure |
| Report and evidence uploads | report upload route endpoint | report API path | success / denied / failure |
| Retention/deletion operations | retention and application delete route endpoint | retention/application delete API path | success / denied / failure |
| Audit CSV export | audit.export | /api/audit.csv | success |

## Event schema

Schema version 2 contains UTC epoch timestamp, actor identifier, action/route endpoint, target path, outcome, correlation/request ID, HTTP method, canonical path and status. The client address field is retained for backward compatibility but written empty; request bodies and query parameters are never recorded. Correlation IDs use the validated X-Request-ID generated/accepted by request observability.

## Access, immutability and export

Only authenticated SecGuard administrators may query or export the trail. The Postgres table has a trigger rejecting ordinary UPDATE and DELETE; file-backed storage is append-only by application code and should be mounted with write-only service permissions and protected by host-level backups. The API supports since/until (ISO-8601), actor, action, target, and outcome filters plus bounded limit and offset pagination. CSV exports include schema version and SHA-256 digest response headers, neutralise spreadsheet formulas, and append an audit.export event. The digest is calculated over the exact CSV response bytes.

## Retention

Audit evidence is not removed by scan retention. Archive and expire it only under the organisation's approved audit/privacy schedule and controlled database-administration procedure. See the operations runbook for the append-only boundary and retention responsibility.