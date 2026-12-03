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
