# Data inventory and retention policy

**Status:** Current-state inventory and policy baseline for Phase 5. This document records implemented behaviour and gaps; it does not claim that category-level retention is fully configurable.

## Data inventory

| Category | Current store | Current lifecycle | Retention control / gap |
|---|---|---|---|
| Applications and scan history | Postgres `applications` JSONB or local `data/applications/` | Scan records remain until retention pruning or application deletion | `SECGUARD_SCAN_RETENTION_DAYS`; default 0 keeps all |
| Findings | Postgres `findings` or local JSON | Deleted with the parent application/scan record | Follows scan retention; no independent finding TTL |
| Scan artefacts | Application-specific data files | Removed by application deletion | No independent configurable TTL |
| Audit events | Append-only Postgres `audit_log` or JSONL file | Application code cannot update/delete Postgres rows or truncate the table | No in-app purge setting by design; production log/database archival retention requires an approved operator policy |
| Privacy deletion events | Append-only Postgres `privacy_deletion_events` or JSONL register | Kept as deletion tombstones and partial/completed lifecycle evidence | No automatic purge; preserve long enough for backup restore and deletion replay |
| Legal holds | Postgres `privacy_legal_holds` or local JSON | Active holds block deletion; released holds retain release metadata | No automatic purge; retain hold history under the approved legal policy |
| Sign-in sessions | Postgres `sessions` or local session JSON | Absolute expiry from `SECGUARD_SESSION_HOURS`; expired sessions are purged on session writes and scheduled retention runs | Session lifetime is configurable; a separate scheduled cleanup is not currently provided |
| Pending OAuth state | Same session store | Single-use state, 10-minute TTL | Fixed `PENDING_TTL_SECONDS`; expired records are purged on writes |
| Advisory cache | Postgres `advisory_cache` or local cache JSON | TTL, explicit invalidation and pruning | Source-specific TTL; default six hours for OSV lookups |
| Generated evidence packages | Generated in memory for download | Not persisted by the export endpoint | No retained server-side archive unless an operator/customer separately stores the downloaded package |
| Backup archives | External backup storage | Independent backup lifecycle and deletion-register replay | Governed by the deployment's backup retention policy in [operations](../operations.md) |

## Implemented scan retention behaviour

- `SECGUARD_SCAN_RETENTION_DAYS=0` keeps all scan records.
- A positive value establishes the age cutoff.
- `GET /api/retention/policy` exposes the effective value, enabled state, configuration validity, newest-scan safeguard, dependent finding deletion and audit action to administrators.
- Every scheduled retention run also purges expired signed-in sessions and pending OAuth state from Postgres or the file store. `expired_sessions_deleted` is included in the run result and append-only audit metadata; a cleanup failure is returned as a partial result instead of being hidden.
- `GET /api/retention/runs` exposes bounded, paginated execution history from the append-only audit log to administrators, including outcome, aggregate counts, request ID and session-cleanup result without exposing application identifiers. Malformed or negative settings are reported as invalid and resolve to a disabled effective value.
- The newest scan for each system is always retained, even when older than the configured window.
- Expired scans are deleted together with their findings. Every candidate is checked against the legal-hold register while holding the per-application privacy lock; an active hold prevents pruning and is returned separately as `held`.
- Each prune execution (including CLI and scheduled-worker runs) writes a durable `retention.prune` audit event with the policy window, dry-run flag and aggregate counts. It does not put application identifiers or finding evidence in audit metadata.
- The prune command supports dry-run; the API requires an administrative API token.
- Pruning is an explicit scheduled operation. Operators must schedule it and monitor its result; configuration alone does not run a cleanup job.
- A deployment-ready GitHub Actions template is provided at [`integrations/github/secguard-retention-worker.yml`](../../integrations/github/secguard-retention-worker.yml). Copy it to `.github/workflows/secguard-retention-worker.yml` in the deployment repository and configure `SECGUARD_URL` plus an administrator-scoped `SECGUARD_API_TOKEN`. It runs at 02:17 UTC daily; manual runs default to dry-run. The endpoint is protected by the administrative token and every POST is captured by the append-only audit hook. The workflow output contains only the retention window, dry-run state and count, not application identifiers.
- GitHub Actions scheduled execution is best-effort and can be delayed. A managed/server scheduler is preferable where a fixed execution time or stronger operations guarantees are required.

Example dry run:

```bash
python -m backend.storage.retention --days 90 --dry-run
```

The API equivalent is `POST /api/retention/prune?dry_run=1` with the configured administrative token.

## Deletion and legal-hold safeguards

Application deletion uses a caller-supplied idempotency request ID, records started/partial/completed events, and retries cleanup after partial failures. The administrator endpoint `GET /api/privacy/deletions/{request_id}` returns the affected application, latest status (`in_progress`, `partial`, `held` or `completed`), failed cleanup steps and a timestamped lifecycle timeline; `GET /api/privacy/deletions/export` remains the complete backup/replay register. An active legal hold blocks deletion. The append-only deletion register is deliberately retained so backup restoration can replay completed deletions and prevent deleted data from silently reappearing.

Deletion covers the SecGuard-owned application record, findings, scan files/evidence, finding triage, team assignments and display-name overrides. External source repositories and third-party provider records are not deleted by SecGuard.

## Evidence export lifecycle

System evidence is generated on demand and includes allow-listed scan provenance, bounded finding metadata, objective outcomes, time-filtered audit events and a SHA-256 manifest. Portfolio evidence export includes only systems visible to the requesting identity and supports a selected time window. The export action itself is audited. Packages intentionally omit source snippets, raw locations, credentials, IP addresses and arbitrary event metadata.

A downloaded evidence package is outside SecGuard's server-side retention boundary. The receiving organisation must apply its own access, encryption and retention policy.

## Operational requirements

1. Set and review `SECGUARD_SCAN_RETENTION_DAYS` explicitly; do not rely on the default in production.
2. Schedule scan pruning at a low-traffic interval and alert on non-zero cleanup errors or repeated missed runs.
3. Retain the append-only audit and deletion registers according to the organisation's approved compliance schedule; do not weaken database immutability to make routine pruning easier.
4. Ensure backups outlive the operational scan window where recovery requires them, and replay deletion tombstones before restored data is returned to service.
5. Review Application Insights/Log Analytics ingestion retention separately from the Postgres audit table.
6. Record legal holds, exceptions, retention changes and export requests in the audit history.

## Phase 5 gaps that remain open

- Retention policies are not yet independently configurable by data category or organisation.
- Audit and privacy-register archival/retention schedules require an approved operational policy; no automatic purge is implemented.
- Session cleanup is coupled to the scheduled retention invocation; a deployment that has not installed the retention workflow still relies on opportunistic cleanup during session writes.
- Retention run history is persisted in the append-only audit log and available through `GET /api/retention/runs`; scheduled GitHub Actions execution remains best-effort and automatic alert delivery on failed/missed runs is not yet configured.
- Organisation-scoped retention and deletion are blocked on the tenant isolation work in #120.

Do not mark Phase 5 retention acceptance complete until these gaps are resolved, tested for partial failures and backup/restore interactions, and reviewed by the data owner.
