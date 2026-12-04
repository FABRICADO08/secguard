# External privacy deletion-register backup

SecGuard stores deletion events in the production PostgreSQL database. A database backup taken before a deletion can restore records that have since been erased, so the latest deletion register must be retained independently and replayed against the isolated recovery database before service traffic resumes.

## Daily export

The `.github/workflows/privacy-register-backup.yml` workflow runs daily at **01:37 UTC (03:37 South Africa time)**, after the 01:17 UTC independent PostgreSQL backup. It can also be run manually from GitHub Actions.

The workflow:
1. Calls the production `GET /api/privacy/deletions/export` endpoint over HTTPS using a GitHub Actions secret.
2. Validates the JSON schema and every event's required fields.
3. Encrypts the register using GPG AES-256 and the same separately stored backup passphrase as the database backup.
4. Decrypts it again and compares the plaintext byte-for-byte before upload.
5. Uploads only the encrypted register and a non-sensitive manifest under `postgres/privacy/` in the restricted Azure backup container.
6. Removes plaintext and temporary files from the runner.

The `postgres/privacy/` prefix is intentionally beneath the existing `postgres/` lifecycle prefix so the 35-day Azure retention rule covers both database and privacy backups.

## One-time GitHub configuration

In **FABRICADO08/secguard → Settings → Secrets and variables → Actions**, add:

| Type | Name | Value |
| --- | --- | --- |
| Secret | `SECGUARD_PRIVACY_EXPORT_API_TOKEN` | The current `secguard-api-token` value from Azure Key Vault |

The workflow defaults to `https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net`. Set the optional `SECGUARD_PRODUCTION_URL` Actions variable only when the production host changes. The workflow reuses the existing `SECGUARD_BACKUP_ENCRYPTION_PASSPHRASE`, `AZURE_BACKUP_STORAGE_SAS`, `AZURE_BACKUP_STORAGE_ACCOUNT` and `AZURE_BACKUP_CONTAINER` configuration. Do not paste secret values into issues, pull requests, workflow inputs or chat. Do not put the API token in a repository variable.

After confirming the API-token secret and existing backup settings, run **External privacy deletion register backup** manually once. Confirm that the run succeeds and that both encrypted files appear under `postgres/privacy/` in the Azure container. The workflow must not be treated as operational until this first live export and upload succeeds.

## Recovery

The GitHub Actions workflow **Restore encrypted Neon backup to isolated recovery database** accepts `privacy_register_blob` and `privacy_manifest_blob` inputs. Supply both exact blob names from `postgres/privacy/` to have the workflow verify the encrypted and decrypted checksums, decrypt the register, check out the source commit associated with the database backup, and run the replay script against the isolated recovery database. The sanitized restore evidence records the replay count and failure count. If those inputs are omitted, the evidence explicitly marks privacy replay as pending; that run is not a complete privacy-safe recovery exercise.

For a database restore, retrieve the matching encrypted privacy register and manifest from `postgres/privacy/` using the time-limited read-only SAS. Verify the encrypted SHA-256 against the manifest, decrypt in the restricted recovery workspace using the separately held backup passphrase, and replay it against the isolated restored database:

```bash
gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 \
  --decrypt secguard-privacy-YYYYMMDDTHHMMSSZ.json.gpg \
  > /secure/recovery/privacy-register.json

python scripts/replay_privacy_deletions.py /secure/recovery/privacy-register.json
```

Supply the passphrase to GPG through a protected secret-input mechanism; do not put it in shell history or command-line arguments. The replay script applies the latest started, partial and completed deletion event for each request idempotently. Require `failed: 0`, then independently verify the affected applications, findings, evidence files and related records are absent before reopening traffic.

The register is sensitive: it contains application IDs, request IDs, actors and deletion history. Keep it encrypted at rest, restrict restore access, and never attach plaintext registers to GitHub artifacts or public issues.
