# Operations runbook

## What holds state

| Store | Postgres (`POSTGRES_URL` / `DATABASE_URL` set) | File storage |
| --- | --- | --- |
| Scans, findings, names, triage, settings | `applications`, `findings`, `application_names`, `finding_triage`, `portfolio_settings` | `data/applications/`, `data/*.json` |
| Sign-in sessions | `sessions` | `data/sessions/` |
| Audit log | `audit_log` (append-only trigger) | `data/audit/audit.jsonl` |
| Rate limits (disposable) | `rate_limits` | memory |
| Schema version | `schema_migrations` | — |

Production should run on Postgres. App Service's local disk is not backed up, and it is reset when the app is redeployed or moved to another instance.

## Rate limiting

Production rate-limited routes require Postgres. The `rate_limits` table is shared across application workers and instances, and each request consumes budget through one atomic upsert. A missing or unavailable Postgres backend causes a fail-closed HTTP 503 response with `Retry-After: 30`; there is no production in-memory fallback. Alert on the structured error message `Shared rate-limit backend unavailable`, and restore database connectivity before reopening traffic. Local development without Postgres uses a process-local limiter and is suitable only for a single worker; it is not representative of a multi-worker deployment. The CI suite includes a real Postgres concurrency test; set `SECGUARD_TEST_POSTGRES_URL` to run that integration test locally.

## Recovery objectives and ownership

| Objective | Target | Current approval status |
| --- | --- | --- |
| Recovery point objective (RPO) | No more than 24 hours of committed application data | **Approved 2026-12-04** by the SecGuard service owner |
| Recovery time objective (RTO) | Restore core service and validated data within 4 hours | **Approved 2026-12-04** by the SecGuard service owner |

**Recovery responsibilities**

- SecGuard service owner: approve RPO/RTO targets, declare recovery priority and authorize production failover.
- Backup operator: monitor nightly Postgres/file backups, encryption, integrity checks and backup expiry.
- Restore operator: provision an isolated target, execute restore and tombstone replay, validate readiness and record measured RPO/RTO.
- Key custodian: recover Key Vault secrets/keys and managed-identity permissions through the break-glass process.
- Privacy/data owner: approve retention exceptions, legal holds and deletion-register handling during recovery.

**Approval record (2026-12-04):** The SecGuard service owner approved the 24-hour RPO and 4-hour RTO targets. The approval is recorded in [Phase 0 issue #134](https://github.com/FABRICADO08/secguard/issues/134). These are internal product recovery targets, not a customer-facing SLA. Record the measured RPO/RTO, operator and incident evidence in the service evidence register during each recovery exercise.


The SecGuard service owner is incident commander and approves recovery/traffic cutover. The platform operator performs database and file restoration. The security owner controls backup encryption keys and restore credentials. The privacy/data owner supplies the deletion register and confirms that deletion requests are reapplied before traffic resumes. Record the named people and on-call contacts in the organisation's service register; do not rely on this repository as an on-call directory.

## Backups

**Scope and frequency**

- **Postgres:** provider-managed PITR is the primary recovery path. Take a logical custom-format `pg_dump` at least nightly and after a material schema/data migration. Store it outside the database provider.
- **File-backed fallback:** when `SECGUARD_ALLOW_FILE_STORAGE=1` is deliberately enabled (or Postgres is not configured for local development), archive the complete `data/` tree at least nightly and restore it to an empty persistent data directory. Never treat App Service local disk as durable.
- **Current production persistence boundary:** with the required production Postgres connection configured, application records, findings, triage, names/settings, sessions, audit events, privacy deletion events and legal holds are stored in Postgres. Model uploads are parsed into application data and persisted in Postgres; the current PDF report routes generate responses in memory rather than persisting report files. Therefore the encrypted Postgres backup covers current production business state. Do not add local file persistence to production features without first providing durable object storage or a persistent volume and including it in the backup/restore process.
- **Configuration:** retain a versioned inventory of setting names, non-secret values, Key Vault secret URIs, managed-identity IDs, database endpoint/region, application version and deployment commit. Never export secret values into the backup.
- **Key material:** keep production secrets and encryption keys in Azure Key Vault. Enable soft delete and purge protection, document the vault's recovery procedure, and maintain a separately controlled Key Vault key/secret recovery process. Do not put key material in the database dump or file archive.

**Frequency and retention**

- Provider PITR: retain at least the provider's configured recovery window; verify the actual plan supports the service RPO.
- Logical database dump and `data/` archive: nightly, with at least 35 days of retention unless the approved audit/privacy policy requires longer.
- Monthly synthetic restore drill in GitHub Actions; quarterly restore of a recent representative non-production backup into an isolated recovery environment.
- Keep the restore-drill result manifest, checksums, source commit, backup timestamp, measured duration, operator and any corrective actions in the operations evidence register.

**Encryption and access**

Use TLS for database connections and uploads. Provider storage must encrypt data at rest. Encrypt logical dumps and archives before or during transfer to object storage using the organisation's approved server-side/customer-managed encryption key. The backup writer identity may create/list backup objects but must not read application secrets or delete retained backups. Restore operators receive time-limited read access; key administrators are separate from restore operators. Require MFA for human access, log all reads/deletes, and test key recovery as part of the quarterly drill. Never attach a real production dump to a public GitHub Actions artifact.

For a manual logical dump, use a restricted scratch directory and restrictive permissions:

```bash
umask 077
pg_dump --format=custom --no-owner --no-acl --file="secguard-$(date +%F).dump" "$POSTGRES_URL"
pg_restore --list "secguard-$(date +%F).dump" > "secguard-$(date +%F).toc"
sha256sum "secguard-$(date +%F).dump" > "secguard-$(date +%F).sha256"
```

Encrypt the dump and file archive using the approved backup-vault encryption policy before transferring them out of the restricted scratch directory. Treat both as highly sensitive: they contain sessions, GitHub repository details, audit data and uploaded artefacts.

## Triggering the real encrypted Neon restore drill

The workflow `.github/workflows/restore-encrypted-neon-backup.yml` supports both **Run workflow** (`workflow_dispatch`) and a restricted push trigger. The push trigger is limited to branches matching `restore-drill/**` and commits that change `.github/restore-drill/trigger.txt`. It does **not** run on pushes to `main`, application feature branches or normal deployments.

Use the restricted push trigger if the GitHub Run workflow control is unresponsive:

1. Create a new branch from the latest `main` named `restore-drill/<unique-run-id>`.
2. Add `.github/restore-drill/trigger.txt` with exactly these non-secret key/value fields, replacing every timestamp and target with the intended backup and a fresh empty isolated database:
   ```text
   backup_blob=postgres/secguard-neon-YYYYMMDDTHHMMSSZ.dump.gpg
   manifest_blob=postgres/secguard-neon-YYYYMMDDTHHMMSSZ.manifest.json
   privacy_register_blob=postgres/privacy/secguard-privacy-YYYYMMDDTHHMMSSZ.json.gpg
   privacy_manifest_blob=postgres/privacy/secguard-privacy-YYYYMMDDTHHMMSSZ.manifest.json
   restore_database_name=secguard_restore_test_<unique-suffix>
   ```
3. The workflow validates filename formats, requires each manifest timestamp to match its encrypted object, and restricts the target name to the `secguard_restore_test` prefix. It then downloads the encrypted database and privacy register, verifies both manifests and checksums, restores into the empty isolated Neon database, replays privacy tombstones, runs readiness/data validation and measures RPO/RTO.
4. Commit and push the trigger file. Review the restore run and its sanitized evidence artifact. The push trigger is a deliberate recovery action, not a deployment trigger.
5. Do not rerun against a populated target. Use a fresh isolated database name for each exercise.

The manual workflow-dispatch path accepts the same four exact blob names and a recovery database name. Its defaults are a convenience snapshot and will age; select the latest verified backup and matching privacy register for the exercise. A privacy register and matching manifest are required for a privacy-safe recovery. Never place credentials, tokens, SAS URLs, connection strings or other secrets in the trigger file.

## Restore and restore-drill procedure

1. Declare the incident, record the recovery point, stop traffic or scale the application to zero, and open an incident record.
2. Provision a **new, empty** Postgres database in the recovery region/provider. Do not overwrite the live database.
3. Retrieve the encrypted dump/archive and the matching Key Vault recovery material using the break-glass procedure. Verify object checksums and decrypt in a restricted recovery workspace.
4. For a logical database restore, run `pg_restore --no-owner --no-acl --exit-on-error --dbname="$NEW_POSTGRES_URL" secguard-YYYY-MM-DD.dump`. For PITR, restore to a new database at the selected timestamp.
5. If the recovered deployment uses the file-backed fallback, restore its complete `data/` archive to an empty durable data directory and verify the checksum manifest before mounting it. The current production Postgres configuration does not persist report PDFs or uploaded model files on the App Service disk.
6. Run the repeatable drill script against the source and a separate empty target:
   ```bash
   export SECGUARD_DRILL_SOURCE_POSTGRES_URL="$SOURCE_POSTGRES_URL"
   export SECGUARD_DRILL_TARGET_POSTGRES_URL="$NEW_POSTGRES_URL"
   export SECGUARD_DRILL_DATA_DIR="data"
   export SECGUARD_DRILL_OUTPUT_DIR="/secure/recovery/secguard-drill"
   bash scripts/restore_drill.sh
   ```
   The script refuses a non-empty target, creates a custom-format dump, verifies its restore catalogue, restores the database, archives/restores `data/`, verifies file hashes and records schema version, application/finding/audit counts and elapsed time in `result.json`. It does not print connection strings. Keep the output directory restricted; its dump and data archive are unencrypted working files and must be encrypted before external retention.
7. Confirm schema migrations, expected application/finding rows, audit entries, append-only audit trigger, restored artefact contents and file hashes. Run the normal test suite and confirm `GET /api/health/ready` returns 200.
8. Replay started, partial and completed deletion tombstones from the external register before traffic resumes: save the exported JSON as /secure/recovery/privacy-register.json and run `python scripts/replay_privacy_deletions.py /secure/recovery/privacy-register.json`. The script reapplies every completed deletion request idempotently against the restored application and related stores. Confirm it reports zero failures. Re-run configured retention pruning in dry-run mode, inspect the result, then apply it. Backups can contain records deleted after the backup timestamp; do not reopen traffic until those tombstones are replayed.
9. Restore Key Vault references and managed-identity access, deploy the same or a compatible release, verify OAuth and a controlled test scan/report, then switch traffic. Record actual RPO, RTO, backup identifier, source commit, checksum, schema version, validation evidence, operator and incident approval.

The `Backup and restore drill` workflow runs a real Postgres dump/restore against an isolated Postgres 18 service with representative application, findings, portfolio, audit and file artefact data. It runs on pull requests, pushes to main, monthly and on manual dispatch. Its non-sensitive result/checksum evidence is retained as a 90-day workflow artifact. This is an automated synthetic drill; it does not replace the quarterly restore of a representative non-production backup or prove production provider PITR/Key Vault recovery.

## Quarterly non-production restore evidence

The monthly GitHub Actions drill is synthetic and does not satisfy this quarterly operator exercise. Each quarter, the restore operator must select a recent representative **non-production** backup and restore it into a separate, isolated, empty recovery database and data directory. Never upload a real database dump, file archive, connection string or secret to GitHub Actions artifacts or a public repository.

Before starting, record the source environment, backup identifier and timestamp, source commit/schema version, configured PITR window, approved recovery region and the operator. Use the procedure above, including checksum verification, restore validation, privacy-deletion tombstone replay, retention dry-run/review, readiness checks and a controlled application smoke test. Measure actual recovery-point age and elapsed restore time against the approved 24-hour RPO and 4-hour RTO.

Record one evidence entry per exercise in the organisation's restricted service evidence register. The entry must include:

| Field | Required evidence |
| --- | --- |
| Exercise date and quarter | UTC start/end timestamps and reporting quarter |
| Operator and approver | Named restore operator and service-owner approval |
| Backup provenance | Non-production source, backup ID, backup timestamp and source commit |
| Recovery target | Isolated target identifier and region; do not record credentials |
| Integrity | Backup and data-archive SHA-256 checksums and restore catalogue verification |
| Data validation | Schema version and expected/actual application, finding and audit counts |
| Privacy validation | Deletion-register replay result, legal-hold check and retention result |
| Service validation | Readiness response and controlled sign-in/scan/report smoke-test outcome |
| Measured objectives | Actual RPO and RTO, with pass/fail against approved targets |
| Outcome and follow-up | Pass/fail, incident/reference ID, corrective actions, owner and due date |

Retain the evidence register entry and non-sensitive manifests according to the approved operational evidence policy. Keep encrypted backups and database/file archives in their approved restricted storage; retain the CI synthetic evidence artifact for 90 days only. A missed or failed quarterly exercise is an operational exception and must remain visible until remediated and re-tested.

## Post-restore OAuth, scan and report smoke workflow

After a successful real encrypted restore from a `restore-drill/**` branch, the `.github/workflows/post-restore-smoke.yml` workflow runs automatically through GitHub's `workflow_run` event. It downloads only the sanitized 90-day restore evidence artifact, validates the isolated target database name and derives a masked connection URL from `SECGUARD_RESTORE_POSTGRES_URL`.

The workflow starts the current application code locally against that isolated recovery database. It checks that readiness reports Postgres storage as healthy, verifies that the production GitHub OAuth initiation route redirects to GitHub authorization, then uses the restricted administrative API token to scan SecGuard's own public `/api/health` endpoint. It reads the created application and findings back from Postgres and retrieves the generated PDF report. The scan is written only to the isolated recovery database; it does not modify production application data.

The workflow uses `SECGUARD_PRIVACY_EXPORT_API_TOKEN` as the master API token inside the ephemeral runner. It never prints the token or database URL. Its 90-day evidence artifact contains the isolated database identifier, readiness outcome, OAuth initiation result, synthetic application identifier, finding count and PDF checksum only.

**Important OAuth limitation:** this verifies that the OAuth initiation route redirects to GitHub. It does not perform an interactive user authorization or prove that the callback completed and established a browser session. The service owner must still complete and confirm an interactive browser sign-in after the recovery drill. Do not mark OAuth end-to-end acceptance complete based solely on the automated redirect check.

## Schema changes

Add a new numbered entry to `MIGRATIONS` in `backend/storage/db.py`; never edit a version that has already been applied. Migrations run in one transaction under an advisory lock the first time a process opens a connection. Take a backup before deploying a release that adds a migration.

## Audit trail and exports

The audit API records state-changing requests with actor, action/endpoint, target path, outcome, UTC timestamp and request correlation ID. It excludes request bodies, query strings, credentials, raw evidence and client IP addresses. Authenticated administrators can filter by ISO-8601 since/until, actor, action, target and outcome, and page using bounded limit/offset. CSV exports expose schema-version and SHA-256 integrity headers and create their own audit.export event. Postgres rejects ordinary audit UPDATE/DELETE operations. See [the audit event coverage matrix](security/audit-event-matrix.md) for workflow mapping.


## Retention

`SECGUARD_SCAN_RETENTION_DAYS` (default `0`, keep everything) sets how many days a scan is kept after its last update. Each system's newest scan is always kept. Inspect the effective, validated value and safeguards through `GET /api/retention/policy` with administrator credentials. A malformed or negative setting is reported as invalid and remains disabled. Prune once a day:

```bash
curl -fsS -X POST -H "Authorization: Bearer $SECGUARD_API_TOKEN" https://<host>/api/retention/prune
```

or run `python -m backend.storage.retention` on the host. Add `?dry_run=1` or `--dry-run` to see what would be removed. Each prune request is recorded in the append-only audit log. The operation isolates failures per scan: it continues with other candidates, returns `status: partial` with the affected application IDs and exception classes, and responds with HTTP 207 rather than claiming success. A partial run is also recorded as `outcome: partial` with aggregate failure counts. Re-run after resolving the underlying storage problem; successfully deleted scans are absent on retry and held scans remain protected.

For a GitHub Actions scheduler, copy [`integrations/github/secguard-retention-worker.yml`](../integrations/github/secguard-retention-worker.yml) to `.github/workflows/secguard-retention-worker.yml` in the deployment repository. Configure repository secrets `SECGUARD_URL` and `SECGUARD_API_TOKEN` with an administrator-scoped key. The workflow runs daily at 02:17 UTC; manual dispatch defaults to a dry run. It logs only the configured retention days, dry-run flag and deletion count, not application IDs. GitHub scheduled runs can be delayed; use a managed/server scheduler for tighter operational timing.

Sessions expire on their own. The audit log is never pruned by SecGuard; archive and trim it according to your compliance policy, using a database role that bypasses the trigger.


## Deletion and privacy requests

SecGuard's scan-retention job is not a complete data-subject erasure workflow. Treat deletion requests as controlled operational tasks and follow the organisation's approved legal/privacy process.

### Delete an application and its scan data

1. Confirm the requester's authority and identify the exact application record. Record the request/ticket reference outside the data being deleted.
2. If evidence must be retained, export the required scan/report and audit evidence first, under the organisation's access policy.
3. Check for an active legal hold. The deletion API refuses to proceed while a hold is active.
4. Export the current deletion register with `GET /api/privacy/deletions/export` and store the JSON outside the application database and backup provider as a baseline. After the deletion request reaches a terminal state, export it again; the post-deletion copy is the tombstone source for older backup restores.
5. Submit deletion with a unique, stable idempotency key:
   ```http
   DELETE /api/applications/{application_id}
   Authorization: Bearer <SECGUARD_API_TOKEN>
   Idempotency-Key: privacy-2026-000123
   Content-Type: application/json

   {"request_id":"privacy-2026-000123"}
   ```
6. A completed response means application records, findings, scan/evidence files, finding triage, team assignments and display-name overrides were removed. A 409 means a legal hold blocks deletion; a 207 means one or more cleanup steps failed. Retry the same request ID after resolving the reported failure; a completed retry is idempotent.
7. Export the deletion register again and verify it contains the request's completed event. Verify the application no longer appears in `GET /api/applications`, its detail endpoint returns 404, and app-scoped files, findings, triage and team references are gone. Record the request ID and completion status in the organisation's privacy-request register.

### Retention boundaries

- `SECGUARD_SCAN_RETENTION_DAYS` applies to old scan records and always preserves the newest scan for each system. It is not a per-person deletion mechanism.
- The audit log is append-only and is not pruned by the scan-retention job. It contains actor, request path, status and request correlation metadata; client IP addresses are excluded. Do not silently edit or truncate audit evidence to satisfy an informal request.
- Postgres backups, point-in-time recovery windows, logical dumps and file-storage archives may continue to contain deleted records until their documented expiry. Track deletion requests so restored data can be rechecked and the deletion reapplied before the restored service is reopened.
- Session and GitHub trust records are separate from application scan records; application deletion does not itself revoke a user's GitHub authorization or remove every related audit entry.

### Audit-log erasure and compliance boundary

The Postgres audit table has a trigger that rejects ordinary UPDATE and DELETE operations. If a validated legal/privacy request requires removal or redaction of personal data from audit records, the data controller must approve the scope and retention basis. Use a separately authorized database-administration procedure, preserve required evidence and record the exception in the privacy-request register. For file storage, apply the equivalent controlled archive procedure. Do not bypass the append-only control as routine maintenance.

These procedures support controlled retention and deletion operations; they do not by themselves certify GDPR or CCPA compliance. The organisation operating SecGuard remains responsible for defining lawful basis, response deadlines, data residency, backup expiry and evidence-retention requirements.

## Related guides

- [Architecture](architecture.md) explains the data flow and persistence boundaries.
- [Deployment](deployment.md) documents production configuration, release and rollback.
- [Testing matrix](testing-matrix.md) documents the deterministic test coverage.
- [Independent Neon PostgreSQL backups](neon-independent-backups.md) documents the daily encrypted export to Azure Blob Storage and restore procedure.
- [External privacy deletion-register backup](privacy/external-deletion-register-backup.md) documents the daily encrypted tombstone export and restore replay.

## Offline and air-gapped repository scanning

SecGuard supports a two-stage workflow for restricted networks. Refresh metadata in an approved connected environment, transfer the generated bundle through the organisation's controlled media process, then scan inside the air-gapped environment. The scanner never attempts a network fallback when offline mode is selected.

### Refresh and transfer a metadata bundle

Run a normal online scan in a trusted update environment and record successful package-registry and OSV responses:

```bash
python -m backend.repository scan ./checkout \
  --export-offline-bundle ./secguard-metadata.json \
  --offline-source "OSV and approved package registry mirrors"
```

The bundle uses schema `secguard.offline-bundle/1`. It contains the generation timestamp, source label, successful GET responses, OSV batch responses keyed by a SHA-256 digest of the request, and a SHA-256 checksum over the canonical JSON document. Failed upstream requests are not recorded as valid data. Treat the refresh host and transfer channel as trusted supply-chain boundaries: the checksum detects accidental or unauthorised modification only when the expected checksum is delivered through a separately trusted channel; it is not a publisher signature.

Transfer the bundle using approved encrypted/removable-media procedures. Verify its separately communicated SHA-256 digest before importing it. Restrict write access to the refresh process and retain the source, timestamp and digest in the operational change record. Do not edit bundle contents by hand.

### Scan without outbound network access

```bash
python -m backend.repository scan ./checkout \
  --offline-bundle ./secguard-metadata.json \
  --offline-max-age-days 30 \
  --output secguard-report.json
```

`--offline-bundle` implies `--offline`. The scanner uses only the bundle for package registry GET and OSV batch POST responses; GitHub upstream activity lookups and upload are disabled. It does not fall back to live registries, OSV, GitHub or other external services. The simpler `--offline` flag remains available when no snapshot is present, but dependency intelligence is disabled and the report must be treated as incomplete.

The report records `scan.coverage.offline_snapshot`, including source, generation time, age, configured maximum age, response hits and missing-response counts. A stale snapshot or any missing response adds an explicit Offline metadata limitation and marks the scan `partial`; missing data is never interpreted as a clean result. An invalid checksum, schema or timestamp stops the scan before analysis.

### Refresh cadence and limitations

Refresh bundles at least weekly for actively maintained systems, and more frequently where the organisation's threat model requires it. The default maximum accepted age is 30 days; set a stricter value with `--offline-max-age-days`. A snapshot cannot contain advisories or package metadata that were not available to the connected refresh job. Keep refresh logs, transfer approvals, checksum records and bundle expiry aligned with the organisation's vulnerability-intelligence policy.

Offline mode currently snapshots package-registry metadata and OSV vulnerability responses used by repository dependency analysis. It does not mirror arbitrary source code, platform APIs, GitHub repository activity or remote build services. Core local source, secret, infrastructure, manifest, licence-policy and maintainability checks continue to run from the checkout itself.

