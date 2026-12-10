# Secrets management

## Secret inventory

The following values must be treated as secrets when configured:

| Secret | Used by | Storage guidance |
| --- | --- | --- |
| `SECGUARD_SECRET_KEY` | Signs browser sessions | Azure App Service secret setting or Key Vault reference |
| `SECGUARD_API_TOKEN` | Administrative/API operations | Azure App Service secret setting or Key Vault reference; issue separate scoped API keys where supported |
| `SECGUARD_GITHUB_CLIENT_SECRET` | GitHub OAuth | Azure App Service secret setting or Key Vault reference |
| `POSTGRES_URL` / `DATABASE_URL` | Postgres authentication | Azure App Service secret setting or Key Vault reference; require TLS |
| GitHub Actions Azure federated identity | Deploys to Azure | Prefer OIDC federation; do not create a long-lived Azure client secret for this workflow |
| `SECGUARD_GITHUB_TICKET_TOKEN` | Creates/updates GitHub tickets | Store only in the server secret store and scope to the required repositories |
| `SECGUARD_TICKET_WEBHOOK_SECRET` | Authenticates ticket webhooks | Azure App Service secret setting or Key Vault reference |
| Jira/Azure DevOps tokens and SMTP password | Ticket sync and email | Azure App Service secret setting or Key Vault reference |
| Slack/Teams webhook URLs | Sends alerts | Azure App Service secret setting or Key Vault reference |

Non-secret configuration (for example, callback URLs, public URLs, log levels and retention days) may be stored as ordinary App Service settings. Never put secret values in GitHub repository variables, source files, frontend code, screenshots, issues or pull-request descriptions.

## Approved storage and access

- Production server secrets belong in Azure Key Vault and should be exposed to App Service only through Key Vault references. Do not store secret values in plain App Service settings or deployment manifests. If Key Vault references are unavailable during local development, use an untracked local environment file or a local secret manager; never commit it.
- Assign the App Service managed identity only the Key Vault secret-read permission required for the SecGuard vault; do not grant subscription-wide access.
- GitHub Actions should use the repository's encrypted Actions secrets only for deployment configuration that cannot use OIDC. The Azure deployment workflow already uses federated login.
- Use a separate token per integration and grant only the required repository, project or API scope.
- Restrict who can read or change production App Service settings, GitHub Actions secrets and Azure federated credentials.
- Keep secrets out of command-line arguments, logs and CI output. Do not print environment variables or full connection strings when diagnosing failures.
- Local development should use an untracked environment file or a local secret manager; never commit the file.

## Production Azure Key Vault migration

The production migration is an operator-controlled change. Do not paste secret values into a workflow input, GitHub issue, pull request, terminal command argument or chat. Run the transfer from a trusted administrative workstation with Azure CLI authenticated as an authorised Azure administrator. Keep the temporary working directory on encrypted local storage and ensure it is not backed up or synchronised.

### Required Azure permissions

- The operator must be allowed to inspect/update the SecGuard App Service, create or select the dedicated Key Vault, and assign the App Service identity's role at the vault scope. If the current deployment identity lacks those permissions, use an authorised Azure administrator; do not broaden the App Service identity's role.
- Enable the App Service system-assigned managed identity.
- Grant that identity only Key Vault Secrets User on the SecGuard vault. Do not grant subscription-wide access or a write role to the App Service identity.
- Use a Key Vault configured for Azure RBAC, soft delete and purge protection. Record the vault resource ID and managed-identity principal ID in the restricted service evidence register, not in a public issue.

### Migration sequence

1. Confirm the exact subscription, App Service resource group, app name (SecGuard), production slot and a globally unique dedicated vault name. Confirm the required settings are populated before changing anything: SECGUARD_SECRET_KEY, SECGUARD_API_TOKEN, SECGUARD_GITHUB_CLIENT_SECRET, and one of POSTGRES_URL or DATABASE_URL. If any value is missing, stop and have its owner provision it through the approved secret-generation/provider process; do not create a placeholder.
2. Enable the system-assigned identity and capture its principal ID with az webapp identity assign. Record the principal ID in the restricted service register.
3. Create or select the dedicated vault in the same approved region and subscription. A new vault must use Azure RBAC, soft delete, purge protection and the organisation-approved retention period. Confirm any existing vault is dedicated to the SecGuard production boundary.
4. Assign the App Service identity the read-only Key Vault Secrets User role at the vault resource scope. Allow for RBAC propagation before checking references.
5. Transfer existing App Service setting values without putting them in command arguments or logs. Use a private temporary directory (umask 077, mode 700), capture az webapp config appsettings list output directly to a file in that directory, and use a short local script to extract only the four required values (plus optional integration secrets that are actually configured) into individual mode-600 files. The script must fail if a required value is missing or is already a Key Vault reference, must never print values, and must delete the temporary files on exit. Do not commit or upload this directory.
6. For each extracted value file, create the matching vault secret using az keyvault secret set with the --file argument and --output none. Verify only secret names/metadata, never secret values. Do not overwrite an existing vault secret without confirming its owner, version and rotation plan.
7. Replace each production App Service setting with its Key Vault reference, for example: @Microsoft.KeyVault(SecretUri=https://VAULT_NAME.vault.azure.net/secrets/SECGUARD_SECRET_KEY/). Repeat for the API token, GitHub OAuth secret and database connection setting, plus any optional secrets migrated in step 5. The App Service setting must contain only the reference URI, not the secret value.
8. Restart the production App Service, then inspect the App Service Key Vault reference status endpoint. Every required setting must report Resolved. The deployment workflow performs this same value-free verification and must pass before a deployment is allowed.
9. Test readiness, GitHub OAuth sign-in, database connectivity and a controlled scan/report. Confirm no secret values appear in application logs, deployment logs or audit events. Record the operator, change reference, vault ID, role scope, secret names/version IDs, resolution status and validation outcomes in the restricted evidence register.
10. Remove temporary migration permissions from the human operator when the change is complete, retain only the App Service identity's vault-scoped read role, and record the rotation/rollback procedure. Do not delete the old setting values until all references are resolved and the application smoke test passes.

If the migration fails, stop before deployment. Keep the last known-good application version running, preserve the encrypted source settings through the approved recovery process, and remediate the specific permission/reference failure. Never fall back to committing or printing a secret.

## Rotation and revocation

1. Create the replacement credential in the provider first, where overlapping credentials are supported.
2. Update the secret store and restart/redeploy the application so every worker receives the new value.
3. Verify sign-in, database readiness and the affected integration without printing the secret.
4. Revoke the old credential and record the rotation date, owner and affected service.
5. If a credential may have been exposed, revoke it immediately; do not wait for the routine rotation window.

Rotate credentials on the organisation's approved schedule and after personnel, repository, provider or trust-boundary changes. Revoke unused credentials.

## Detection and exceptions

CI runs Gitleaks against repository history. A new verified secret is a release blocker.

- Revoke and rotate the credential before removing it from the working tree or rewriting history.
- Do not suppress a real leaked secret to make CI green.
- If a scanner false positive must be excluded, use the narrowest supported path/fingerprint allow-list, document the reason, assign an owner and set an expiry/review date.
- Keep test fixtures synthetic. Prefer deliberately constructed fake values that do not match real provider credentials.
- Re-run the full-history scan after remediation and check forks, tags, release artifacts and CI logs for copies.

See [security response](response.md) for incident handling.

## Repository secret scanning

Repository scanning checks built-in credential families (including npm, PyPI, Twilio, OpenAI and Azure storage credentials), credential-like assignments with high Shannon entropy, and bounded Base64, hexadecimal and URL-decoded candidates. Candidate values are used only in memory. Findings and logs contain a redacted fingerprint and remediation guidance, never the full value. Candidate values are not sent to third-party verification services.

### Configuration

Create `.secguard/secrets.json` in the repository, or provide organisation-wide JSON through `SECGUARD_SECRET_CONFIG_JSON`. The repository document is bounded to 64 KiB; at most 50 custom patterns are accepted, each with a maximum 200-character expression. Example:

```json
{
  "schema_version": 1,
  "entropy": {
    "enabled": true,
    "threshold": 4.2,
    "minimum_length": 24
  },
  "history": {
    "enabled": false,
    "max_commits": 1000,
    "timeout_seconds": 120
  },
  "patterns": [
    {
      "id": "acme-deployment-token",
      "name": "Acme deployment token",
      "version": 1,
      "regex": "ACME-[A-Z0-9]{20}"
    }
  ],
  "suppressions": [
    {
      "id": "approved-test-fixture",
      "rule_id": "REPO-SEC-005",
      "path_glob": "tests/fixtures/**",
      "fingerprint": "0123456789abcdef01234567",
      "rationale": "Synthetic fixture value used by scanner tests",
      "expires_at": "2099-12-31"
    }
  ]
}
```

Custom patterns may omit `id` and `version`; SecGuard derives a stable id from the name and defaults the version to 1. Explicit ids and positive integer versions are recommended for long-lived organisation rules. Patterns use a restricted regular-expression subset: grouping, backreferences, lookarounds and unbounded quantifiers are rejected; bounded repetitions are limited to 512. Empty-string matches are rejected.

Entropy defaults to enabled, threshold 4.2 bits per character and minimum candidate length 24. Positive and negative fixtures calibrate high-entropy detection and placeholder handling. CI measures a 2,000-line benign configuration fixture with synthetic credential positives and a placeholder negative (five-second threshold), and runs a representative-repository benchmark across Python Flask, Node API, monorepo and offline Python fixtures. The benchmark records scanned files/lines, elapsed time, true/false positives, false negatives and precision, and is published as a workflow artifact.

Git-history scanning is disabled by default. Enable it explicitly with `python -m backend.repository scan . --history` or set `history.enabled` to `true` in the configuration. `--no-history` explicitly disables it even when the configuration enables it. Scans are bounded by the configured commit and timeout limits, which cannot exceed 1,000 commits and 120 seconds. History scans include deleted-secret fixtures; evidence includes the commit, path and a truncated SHA-256 fingerprint only. The SecGuard repository itself enables this bounded history scan in `.secguard/secrets.json`; this repository-local setting does not change the defaults for other scanned repositories.

A configured suppression must include at least one selector (`rule_id`, `path_glob` or `fingerprint`), a rationale of at least ten characters and an ISO-8601 expiry date. Expired suppressions are ignored and counted in scan coverage. Generic `nosec` and `secguard-ignore` comments never suppress secret findings. Inline secret suppression uses `secguard-secret-ignore expires=YYYY-MM-DD reason=...` and also requires a future date and a rationale of at least ten characters. Keep suppressions narrow, review them before expiry and never suppress a confirmed credential leak.
