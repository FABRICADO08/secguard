# Notification subscriptions, delivery and operations

SecGuard sends workspace notifications through the server-configured Slack, Microsoft Teams and email channels. The settings page controls subscriptions and frequency; webhook URLs and SMTP credentials remain server-side secrets.

## Supported event types

| Event | Trigger | Contents |
| --- | --- | --- |
| New critical/high findings | A newly ingested scan adds findings at or above `SECGUARD_ALERT_MIN_SEVERITY` (default `critical`). | Severity, sanitized rule title, stable rule identifier and an authenticated SecGuard application link. Credential-shaped values are redacted; scanner evidence, source snippets, URLs and file paths are deliberately excluded. |
| Retention cleanup failure | A scheduled retention run returns a partial result because one or more scan deletions or expired-session cleanup failed. | Aggregate failed-deletion count and safe error type only; no application identifiers or paths. |
| Repository scan failure | The installed main-branch GitHub Actions workflow reports a failed scan using a verified OIDC identity. | Repository, run number/attempt and GitHub Actions run link. No logs, source snippets or credentials. |
| Objective regression | A new scan changes an objective from met to missed. | Objective label, target, measured value and authenticated application link. |
| Overdue objective | An objective remains missed for the configured number of days (default 30). | Objective label, target, latest value and authenticated application link. |
| Portfolio digest | The notification worker reaches the configured daily or weekly period. | Portfolio health, objective status, open critical/high findings and findings added in the selected one-day or seven-day window, grouped by team/business unit with unassigned systems called out. Each application line includes a deep link to its SecGuard health record when `SECGUARD_PUBLIC_URL` is configured. |

The notification worker checks overdue objectives and digest cadence. Daily/weekly periods are evaluated in UTC. Scan ingestion queues finding and objective-regression events. Scan-failure events are accepted only from registered repositories using the trusted main-branch `secguard.yml` GitHub Actions OIDC identity. Pull-request scans do not upload to the server and do not send scan-failure callbacks.

## Channel capabilities and secure configuration

| Channel | Delivery format | Required server settings |
| --- | --- | --- |
| Slack | Incoming webhook with title, text summary and a SecGuard link. | `SECGUARD_SLACK_WEBHOOK_URL` |
| Microsoft Teams | Workflows webhook with an Adaptive Card and optional open-in-SecGuard action. | `SECGUARD_TEAMS_WEBHOOK_URL` |
| Email | Plain-text email to configured recipients. | `SECGUARD_SMTP_HOST`, `SECGUARD_SMTP_PORT`, `SECGUARD_SMTP_FROM`, `SECGUARD_ALERT_EMAILS`; optional `SECGUARD_SMTP_USERNAME` and `SECGUARD_SMTP_PASSWORD`. |

Webhook delivery requires HTTPS and redirects are disabled. SMTP uses STARTTLS on port 587 and implicit TLS on port 465. Credentials are read only from the server environment; the UI shows whether a channel is configured but never reveals its secret. Delivery logs retain only the exception type, not raw provider error text or webhook URLs.

Set `SECGUARD_PUBLIC_URL` to the public HTTPS SecGuard base URL so notifications can link back to authenticated application pages. The GitHub scan-failure callback obtains a short-lived OIDC token for the fixed SecGuard audience (`api://secguard`); it does not require a long-lived token in the repository.

## Configure subscriptions

Open **Settings → Alerts and digest** as a workspace administrator.

- Select event types independently.
- Select configured delivery channels independently.
- Set digest frequency to `off`, `daily` or `weekly`.
- Set duplicate suppression from 5 to 1440 minutes (default 60).
- Set the overdue-objective threshold from 1 to 365 days (default 30).
- Set the maximum delivery attempts from 1 to 10 (default 5) and retry base delay from 15 to 600 seconds (default 60); retry delays double after each failure and cap at one hour.
- Use **Send test notification** to test configured channels and **Send digest now** for an immediate manual digest.

These are workspace-wide subscriptions. Per-team and per-system recipient ACLs are not enabled because fine-grained team membership/role enforcement is currently paused. The application/team grouping used in portfolio views does not imply a notification authorization boundary.

Disabling all event types, channels or digest frequency does not disable repository scans, policy gates, SBOM generation, ticket sync or other core workflows.

## Delivery queue, deduplication and retries

Every channel delivery is queued separately with an idempotency key and a deduplication scope. Identical event/channel deliveries are suppressed within the configured window; distinct finding summaries and different objective IDs remain separate events. The same explicit GitHub workflow run/attempt or digest period is idempotent.

The worker claims due rows atomically in PostgreSQL. Local JSON storage is supported for single-process development; production deployments should use the configured PostgreSQL database so multiple workers share queue state safely.
Delivery is at-least-once: if a worker crashes after a provider accepts a message but before the sent status is committed, the stale claim is retried and a duplicate may be delivered. Event idempotency and deduplication prevent duplicate queue creation; provider-side delivery itself cannot be guaranteed exactly once.

- The worker sends at most 10 messages per channel per run. Overflow is deferred for at least 60 seconds without consuming a retry attempt.
- A failed delivery becomes eligible for retry after `base`, `2 × base`, `4 × base` and subsequent exponential intervals, capped at one hour; the worker polling interval may delay the actual attempt. The base delay is configurable from 15 to 600 seconds (default 60).
- The maximum attempt count is configurable from 1 to 10 (default 5); exhausted deliveries move to `dead` (dead-letter) status.
- A delivery stuck in `sending` for more than 15 minutes is made eligible for retry.
- The Settings page shows recent event/channel, status, attempt count and safe error type. It does not display message bodies or credentials.
- Test delivery is synchronous and reports the result per configured channel.

## Run the notification worker

Run the worker every five minutes on the SecGuard server:

```cron
*/5 * * * * cd /opt/secguard && .venv/bin/python -m backend.notifications worker >> /var/log/secguard-notifications.log 2>&1
```

Alternatively, copy [`integrations/github/secguard-notifications-worker.yml`](../integrations/github/secguard-notifications-worker.yml) to `.github/workflows/secguard-notifications-worker.yml` in the SecGuard deployment repository and configure repository secrets `SECGUARD_URL` and `SECGUARD_API_TOKEN`. GitHub scheduled runs can be delayed, so a server-side cron or managed scheduler is preferred where prompt retries matter. Use one scheduler for a deployment to avoid unnecessary worker invocations; the queue itself is safe against concurrent PostgreSQL workers.

The older `integrations/github/secguard-digest.yml` filename is retained as a manual-only worker trigger for existing installations; it no longer sends an independent scheduled digest.

The authenticated worker endpoint is:

```http
POST /api/notifications/worker
X-API-Key: <SECGUARD_API_TOKEN>
```

The endpoint processes due digests, overdue-objective checks and a bounded batch of pending deliveries. It does not start scans.

## Delivery status and APIs

- `GET /api/notifications/preferences` – configured channels, event subscriptions and digest settings.
- `PUT /api/notifications/preferences` – update workspace preferences (administrator only).
- `POST /api/notifications/test` – send a test notification to one configured channel or all configured channels.
- `GET /api/notifications/deliveries?limit=50` – recent delivery metadata (administrator only).
- `POST /api/notifications/scan-failure` – trusted OIDC-only workflow failure event; never accepts arbitrary user-supplied repository identities.
- `POST /api/notifications/worker` – API-token-protected worker entry point.

## Privacy and safety

Notifications contain summary-level metadata and authenticated deep links to the relevant application records. Portfolio digests group applications by accountable team/business unit and label unassigned systems; summary totals are calculated once per application even when an application belongs to multiple teams. They do not include secret values, scanner evidence snippets, raw workflow logs or webhook credentials. Slack, Teams and email delivery failures never change scan success, scan persistence or policy-gate outcomes. Delivery errors are isolated, retried and made visible in the queue.
