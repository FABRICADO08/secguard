# Deployment guide

## Supported production shape

Use a Linux Azure App Service (Python 3.12) with a managed Postgres database. The repository includes the build/deploy workflow at `.github/workflows/main_secguard.yml`. A push to `main` runs the build/test job and then deploys the tested artifact to the SecGuard App Service using Azure federated login. `workflow_dispatch` supports a manually initiated deployment.

Postgres is the production persistence layer. JSON file storage is intended for local development or an explicitly configured persistent volume; App Service local disk must not be treated as durable or shared between instances.

## Deployment gate

Every deployment is gated by the reusable CI workflow at `.github/workflows/ci.yml`. The Azure deployment workflow invokes that workflow against the same commit and the deploy job has an explicit dependency on both the package build and the complete CI result. The CI gate includes the test/coverage suite, offline self-scan, full-history Gitleaks scan and runtime SBOM validation. If any required CI job fails, is cancelled or is skipped, the reusable workflow does not complete successfully and the Azure deploy job cannot start. The deployment workflow retains its own build/test and production preflight checks as defence in depth.

For a safe gate dry run, use a short-lived branch and pull request: introduce a deliberately failing assertion in a test, confirm the CI workflow reports failure, and confirm no Azure deployment run is created (the deployment workflow is not triggered by pull requests). Revert the temporary assertion before merging. Do not test this by deliberately breaking `main` or by deploying a failing build to production.

## Required production settings

Set non-secret values as ordinary App Service settings. Store every secret in Azure Key Vault and configure the App Service setting as a Key Vault reference before enabling production mode. Enable the App Service managed identity and grant it only the Key Vault secret-read role for the SecGuard vault.

| Setting | Requirement |
| --- | --- |
| `SECGUARD_PRODUCTION` | Set to `1` to enable fail-fast production validation |
| `POSTGRES_URL` or `DATABASE_URL` | TLS-enabled Postgres connection string; Key Vault reference only |
| `SECGUARD_GITHUB_CLIENT_ID` | GitHub OAuth application client ID |
| `SECGUARD_GITHUB_CLIENT_SECRET` | GitHub OAuth application secret; Key Vault reference only |
| `SECGUARD_SECRET_KEY` | Long random session-signing key; Key Vault reference only; keep stable across restarts and instances |
| `SECGUARD_SECURE_COOKIES` | Set to `1` when served over HTTPS |
| `SECGUARD_API_TOKEN` | Long random administrative/API token; Key Vault reference only |

Production startup rejects missing required values and refuses private-target scanning unless it is explicitly changed in code/configuration policy. Keep `SECGUARD_ALLOW_PRIVATE_TARGETS` off for the public service.

A Key Vault reference uses the App Service reference form `@Microsoft.KeyVault(SecretUri=https://<vault-name>.vault.azure.net/secrets/<secret-name>/)`. Store only this reference string in App Service configuration; do not paste secret values into ordinary settings. The main-branch deployment workflow verifies the system-assigned identity and checks that `SECGUARD_SECRET_KEY`, `SECGUARD_API_TOKEN`, `SECGUARD_GITHUB_CLIENT_SECRET`, and `POSTGRES_URL` (or `DATABASE_URL`) are Key Vault references with status `Resolved`. Deployment validation fails if a required secret is missing, stored as a plain setting or unresolved. The check logs setting names/status only, never values. Do not commit secret values, put them in the frontend or repository workflow variables, or expose them in logs. Rotate by updating the Key Vault secret version and restart/redeploy to refresh the reference.

## App Service Easy Auth and GitHub OAuth

The deployment workflow maintains a narrow App Service Easy Auth `excludedPaths` list for `/api/health`, `/api/health/ready`, `/auth/github/login`, `/auth/github/callback`, and `/api/privacy/deletions/export`. These routes must reach Flask directly: health probes are public, GitHub OAuth uses Flask's server-side one-time state and PKCE validation, and the privacy export still enforces `require_api_token` with `SECGUARD_API_TOKEN`. Excluding these paths from Azure Easy Auth does **not** make the privacy export or other application APIs unauthenticated. Do not broaden the exclusions to `/api/*` or `/auth/*`.

The deployment workflow preserves existing exclusions, adds only these explicit paths and logs the path categories without logging credentials. Verify the production GitHub OAuth initiation route redirects to `github.com/login/oauth/authorize` after deployment.

## Optional settings

| Setting | Purpose |
| --- | --- |
| `SECGUARD_GITHUB_CALLBACK_URL` | Explicit OAuth callback URL; must match the GitHub OAuth app |
| `SECGUARD_PUBLIC_URL` | Canonical public base URL used in generated links and notifications |
| `SECGUARD_PROXY_DEPTH` or `SECGUARD_TRUST_FIRST_FORWARDED_VALUE` | Configure trusted reverse-proxy headers when deployed behind a proxy |
| `SECGUARD_RATE_LIMIT_REQUESTS`, `SECGUARD_RATE_LIMIT_WINDOW` | Shared request budget and window |
| `SECGUARD_SCAN_RETENTION_DAYS` | Scan retention period; `0` keeps scans |
| `SECGUARD_LOG_FORMAT`, `SECGUARD_LOG_LEVEL` | Structured logging format and verbosity |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | Application Insights integration when enabled on App Service |
| `SECGUARD_SLACK_WEBHOOK_URL`, `SECGUARD_TEAMS_WEBHOOK_URL`, SMTP settings | Alerts and weekly digests |
| `SECGUARD_TICKET_PROVIDER` and provider credentials | Optional GitHub Issues, Jira or Azure DevOps ticket sync |

See `backend/config/settings.py` for the complete current environment-variable list and defaults.

## First deployment

1. Create the App Service with Python 3.12 on Linux. Set the startup command to `gunicorn --bind=0.0.0.0:8000 backend.app:app --workers 2 --timeout 120` (adjust the port only if the App Service plan specifies a different one).
2. Provision Postgres and store its TLS-enabled connection string as `POSTGRES_URL` (or `DATABASE_URL`).
3. Configure all required production settings above. Verify the GitHub OAuth callback URL and allowed scopes.
4. Configure GitHub Actions Azure federated credentials for the deployment workflow. The workflow uses OIDC and repository secrets for the Azure client, tenant and subscription identifiers only; it does not need a long-lived Azure client secret. Configure the App Service managed identity and Key Vault references separately.
5. Enable the App Service build-during-deployment setting if using Oryx so `requirements.txt` is installed on the host.
6. Run the CI workflow and deploy from `main`. Postgres schema migrations run transactionally on first use of each schema group.
7. The deployment workflow stamps the deployed commit in `SECGUARD_BUILD_SHA`, restarts App Service workers, and verifies `GET /api/health/ready` returns HTTP 200, storage `ok`, and the exact deployed build SHA. The public health response exposes only this non-secret commit identifier.
8. Sign in with the configured GitHub account, add a non-production test application and verify a scan, findings, audit entry and repository report upload before opening the service to users.

## Supported release and SBOM verification

The release SBOM workflow runs when a GitHub release is published. It checks out the exact release tag, requires both hash-locked dependency files, builds a CycloneDX 1.6 SBOM from the locked runtime dependencies, embeds the release tag and source commit, and uploads secguard-release.cdx.json to that release. The existing legacy v1.0.0 predates the committed lockfiles and is intentionally not backfilled with a misleading SBOM.

For the first supported release after the production-hardening changes are merged:

1. Confirm main is green for CI, CodeQL, dependency-lock verification, Gitleaks and SecGuard self-scan. Confirm requirements.lock and requirements-dev.lock are present on the exact commit to be released.
2. Select the next unused semantic version tag under the repository's release policy. Do not reuse v1.0.0 or move an existing tag.
3. From a trusted workstation with GitHub release-write permission, fetch the latest main and create a published release from that exact commit. Record the selected version and commit in the release record. Do not publish if the tag does not point to the reviewed main commit.
4. Wait for the Release SBOM workflow triggered by the published release. It must complete successfully; a skipped legacy-tag guard is not proof of a new release SBOM.
5. Verify the GitHub release contains the downloadable secguard-release.cdx.json asset. Download it to a temporary directory and confirm CycloneDX format/version, required runtime components, secguard:release-tag equal to the published tag, and secguard:source-commit equal to the tag's commit SHA. Retain the release URL, commit SHA, workflow run and asset checksum in the release evidence register.
6. If the workflow fails or the asset is absent, keep the release marked as blocked for production use until the exact-tag SBOM is generated and attached. Do not attach an SBOM generated from a different commit.

The workflow also retains a 90-day workflow artifact. The GitHub release asset is the durable, user-downloadable SBOM record.

## Release and rollback

- Treat every main-branch deployment as a release. Record the commit SHA and deployment time.
- Take or verify a current Postgres backup before a release that adds a migration.
- Prefer forward fixes for schema changes. Migrations are append-only; older application code refuses a database schema newer than it understands.
- To roll back an application-only change, redeploy the previous known-good artifact only if it is compatible with the current schema.
- If the schema is not backward-compatible, restore a backup/PITR snapshot into a separate database, point the previous release at that database, validate readiness and application data, then switch traffic.
- Do not point an older release at a newer schema and do not restore over the live database before validating the recovery target.

See the [operations runbook](operations.md) for backup, restore, retention, audit export and deletion procedures.
