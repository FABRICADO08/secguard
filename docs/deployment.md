# Deployment guide

## Supported production shape

Use a Linux Azure App Service (Python 3.12) with a managed Postgres database. The repository includes the build/deploy workflow at `.github/workflows/main_secguard.yml`. A push to `main` runs the build/test job and then deploys the tested artifact to the SecGuard App Service using Azure federated login. `workflow_dispatch` supports a manually initiated deployment.

Postgres is the production persistence layer. JSON file storage is intended for local development or an explicitly configured persistent volume; App Service local disk must not be treated as durable or shared between instances.

## Required production settings

Set these in the App Service configuration (or the equivalent secret/configuration store) before enabling production mode:

| Setting | Requirement |
| --- | --- |
| `SECGUARD_PRODUCTION` | Set to `1` to enable fail-fast production validation |
| `POSTGRES_URL` or `DATABASE_URL` | TLS-enabled Postgres connection string |
| `SECGUARD_GITHUB_CLIENT_ID` | GitHub OAuth application client ID |
| `SECGUARD_GITHUB_CLIENT_SECRET` | GitHub OAuth application secret |
| `SECGUARD_SECRET_KEY` | Long random session-signing key; keep stable across restarts and instances |
| `SECGUARD_SECURE_COOKIES` | Set to `1` when served over HTTPS |
| `SECGUARD_API_TOKEN` | Long random administrative/API token; store as a secret |

Production startup rejects missing required values and refuses private-target scanning unless it is explicitly changed in code/configuration policy. Keep `SECGUARD_ALLOW_PRIVATE_TARGETS` off for the public service.

Do not commit any of these values. Rotate them through the hosting secret store and redeploy; never put secrets in the frontend or repository workflow variables.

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
4. Configure GitHub Actions Azure federated credentials for the deployment workflow. The workflow needs the repository secrets referenced by `.github/workflows/main_secguard.yml`.
5. Enable the App Service build-during-deployment setting if using Oryx so `requirements.txt` is installed on the host.
6. Run the CI workflow and deploy from `main`. Postgres schema migrations run transactionally on first use of each schema group.
7. Verify `GET /api/health` and `GET /api/health/ready`; readiness must return HTTP 200 and report storage as `ok`.
8. Sign in with the configured GitHub account, add a non-production test application and verify a scan, findings, audit entry and repository report upload before opening the service to users.

## Release and rollback

- Treat every main-branch deployment as a release. Record the commit SHA and deployment time.
- Take or verify a current Postgres backup before a release that adds a migration.
- Prefer forward fixes for schema changes. Migrations are append-only; older application code refuses a database schema newer than it understands.
- To roll back an application-only change, redeploy the previous known-good artifact only if it is compatible with the current schema.
- If the schema is not backward-compatible, restore a backup/PITR snapshot into a separate database, point the previous release at that database, validate readiness and application data, then switch traffic.
- Do not point an older release at a newer schema and do not restore over the live database before validating the recovery target.

See the [operations runbook](operations.md) for backup, restore, retention, audit export and deletion procedures.
