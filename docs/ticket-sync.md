# External ticket synchronization

SecGuard supports GitHub Issues, Jira and Azure DevOps work items through provider adapters. Ticket creation is explicit from a finding, and automatic ticket creation (when enabled) is controlled by the configured severity threshold. Manual synchronization is available at application level and, for administrators, across all applications.

## Consistency and loop prevention

- A ticket is reserved in the SecGuard record before the provider create call, preventing duplicate tickets from concurrent scans or clicks.
- Provider state is compared with the stored ticket state before any update is sent. A webhook that reflects a SecGuard-originated update therefore does not echo the same update back to the provider.
- GitHub webhook signatures are verified with the configured webhook secret.
- GitHub delivery IDs are recorded per ticket; duplicate deliveries are ignored.
- GitHub issue update timestamps are compared with the last accepted timestamp. Older events are ignored so delayed delivery cannot roll a ticket back to stale state.

## Retry and dead-letter policy

Transient provider failures are recorded on the ticket as a sanitized sync status. SecGuard retries on later sync opportunities with exponential delays of 30 seconds, 2 minutes, 8 minutes, 30 minutes and 2 hours. After five failed attempts the ticket is marked dead-lettered and automatic retries stop. The UI shows the attempt count, next retry time or dead-letter status.

The manual **Sync now** action and administrator-wide sync bypass the backoff and dead-letter stop, clear the prior error state, and attempt synchronization again. A successful provider read or write clears the stored sync error. The stored error contains an operation and generic provider-failure code, not raw provider response bodies or credentials.

## Operational limits

Automatic retries occur on subsequent SecGuard synchronization opportunities (for example, after a scan); SecGuard does not run a separate high-frequency retry worker. If no new scan occurs, use **Sync now** to retry immediately. Provider credentials remain server-side. A failed provider operation is visible in the finding's ticket panel and in the synchronization result returned by the API.
