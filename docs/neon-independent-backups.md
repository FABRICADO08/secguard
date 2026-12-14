# Independent Neon PostgreSQL backups

## Decision

SecGuard production uses Neon PostgreSQL on the Free plan. The Neon branch currently exposes a six-hour history window and no scheduled snapshot schedule. This workflow adds an independent daily logical backup in a private Azure Blob Storage container. Neon history remains useful for short-window recovery, but it is not treated as the only backup.

The workflow runs daily at 01:17 UTC (03:17 Africa/Johannesburg) and on manual dispatch. It uses a direct, unpooled Neon connection, creates a PostgreSQL custom-format archive, encrypts it with GPG AES-256 before upload, verifies the encrypted output can be decrypted and that the archive catalogue is readable, then uploads only the encrypted dump and a non-secret manifest to Azure Blob Storage. Raw dumps, connection strings, passphrases and SAS tokens are never uploaded as GitHub artifacts or written to logs.

## One-time Azure setup

1. Create a dedicated Storage Account in the approved recovery region. Use a private container named `secguard-db-backups`; disable anonymous/public blob access.
2. Enable secure transfer required (HTTPS), storage encryption, blob soft delete (at least 7 days), and container soft delete where available. Restrict the storage account network and administrator access according to the production security policy.
3. In the container, create a container-scoped SAS for **Create** and **Write** only (HTTPS only). Do not grant Read, List or Delete. Use a bounded expiry (90 days is a practical initial rotation interval) and rotate it before expiry. The workflow only creates uniquely named objects.
4. Add a lifecycle management rule scoped to the `postgres/` prefix to delete blobs after **35 days**. Ensure soft-delete retention is understood: deleted blobs may remain recoverable for the configured soft-delete period.
5. Record the storage account and container names as repository Actions variables:
   - `AZURE_BACKUP_STORAGE_ACCOUNT`
   - `AZURE_BACKUP_CONTAINER`
6. Add these repository Actions secrets:
   - `AZURE_BACKUP_STORAGE_SAS`: the container SAS token (omit a leading `?` if the portal copied one).
   - `SECGUARD_BACKUP_POSTGRES_URL`: the **direct/unpooled** Neon connection URI for the production database, with TLS required. Do not use the pooled hostname for `pg_dump`.
   - `SECGUARD_BACKUP_ENCRYPTION_PASSPHRASE`: a unique high-entropy passphrase (at least 32 random bytes). Store the recovery copy in the organisation's approved password/key vault, separately from Azure Storage and GitHub.
7. Never put secret values in repository files, variables, issue comments, workflow logs or chat. Do not use the pooled runtime connection as a substitute for the direct backup connection.

## Run and verify

1. Open **GitHub → FABRICADO08/secguard → Actions → Neon independent encrypted PostgreSQL backup**.
2. Select **Run workflow** on `main`.
3. Confirm the run succeeds and reports that the encrypted backup and manifest were uploaded.
4. In Azure Portal, open the storage account → Containers → `secguard-db-backups` → `postgres/`. Confirm a timestamped `.dump.gpg` and matching `.manifest.json` exist. The manifest contains timestamps, commit provenance and SHA-256 checksums only.
5. Confirm the container's lifecycle policy and soft-delete settings. Keep the daily backup set for at least 35 days.
6. Repeat after the daily scheduled run. Alert on any failed or missing daily run; the service owner must investigate before the 24-hour RPO can be considered met.

## Restore procedure

1. Provision a new, empty PostgreSQL database (never overwrite production).
2. Download the encrypted `.dump.gpg` and matching manifest from Azure Blob Storage using an authorised restore operator identity.
3. Verify the encrypted object SHA-256 against `encrypted_sha256` in the manifest.
4. Retrieve the decryption passphrase from the separately controlled recovery vault. Decrypt in a restricted workspace with file permissions `0600`.
5. Verify the decrypted archive SHA-256 against `decrypted_dump_sha256` and inspect it with `pg_restore --list`.
6. Restore using `pg_restore --no-owner --no-acl --exit-on-error --dbname="$NEW_POSTGRES_URL" secguard.dump`.
7. Continue with the validation and privacy tombstone replay steps in [the operations runbook](operations.md#restore-and-restore-drill-procedure). In particular, replay the external privacy deletion register before restored traffic resumes, then run readiness and controlled sign-in/scan/report checks.
8. Record the backup timestamp, object identifier, checksums, source commit, target, operator, start/end timestamps, validation results and measured RPO/RTO in the restricted service evidence register.

## Security and operational limitations

- The GitHub Actions SAS secret is a write-only, container-scoped credential. It cannot list, read or delete backups. Rotate it before expiry; a failed upload after SAS expiry is a backup incident.
- The encryption passphrase is not stored with the ciphertext. Loss of the separately held recovery copy makes the backup unusable; test key recovery quarterly.
- GitHub-hosted runners are ephemeral. Temporary plaintext dump files are removed at job end, including failure paths. The workflow never publishes a real database dump as an Actions artifact.
- The manifest and GitHub run are operational evidence, not a substitute for restoring a real backup.
- This workflow backs up the PostgreSQL database only. It does **not** make App Service local `data/` files durable or back them up. Production report/evidence files must be moved to durable object storage or covered by a separately tested file-backup job before the full application recovery objective can be claimed.
- The six-hour Neon history window remains unchanged. Daily independent backups improve protection against provider/account incidents, but the latest completed daily export can be up to 24 hours old. The 24-hour RPO is met only when the schedule succeeds and the latest verified backup is no more than 24 hours old.
- A quarterly restore from a representative non-production backup, including privacy tombstone replay and service smoke tests, remains required by Phase 0 issue #134.

## Isolated real-backup restore drill

The manual workflow `.github/workflows/restore-encrypted-neon-backup.yml` downloads one explicitly named encrypted backup and its manifest from the private container, verifies both the manifest identity and encrypted SHA-256, decrypts with the separately held passphrase, checks the decrypted SHA-256 and PostgreSQL archive catalogue, and restores only into a dedicated empty recovery database. It refuses to run unless the target URL names `secguard_restore_test` and the database contains no application objects. It records schema/application/finding/audit counts in a sanitized 90-day Actions artifact and removes the temporary plaintext dump in an always-run cleanup step.

Required additional repository secret:
- `AZURE_BACKUP_STORAGE_READ_SAS`: a separate, short-lived, container-scoped **Read-only** SAS for the restore operator. Do not add Read or List permissions to the backup workflow's write-only SAS. Rotate this read SAS after the restore exercise and before its expiry.

The restore target must be a new, isolated Neon database. Never point `SECGUARD_RESTORE_POSTGRES_URL` at production. The workflow is manual-only and must be run from `main` after merge. The default blob names select the first verified backup created on 2026-12-04; select the matching timestamped dump and manifest together if using a later backup.

This workflow verifies database restoration only. It does not restore the App Service `data/` directory, replay the external privacy deletion register, or run production application OAuth/scan/report smoke tests. Those checks remain required before the full application RPO/RTO can be accepted. A successful workflow run is evidence of the PostgreSQL backup path, not a complete disaster-recovery sign-off.

