# External ticket synchronization

SecGuard exposes one provider-neutral ticket link (provider, external ID, HTTPS URL, state and last-sync metadata). Ticket creation is explicit from a finding, and automatic ticket creation (when enabled) is controlled by the configured severity threshold. Manual synchronization is available at application level and, for administrators, across all applications.

## Provider capability matrix

| Provider | Create fields | Read mapping | Write mapping | Direction |
|---|---|---|---|---|
| GitHub Issues | Title and Markdown body; the body includes application, severity, rule, location, recommendation and SecGuard link. | Open maps to `open`; closed with `not_planned` or `duplicate` maps to accepted risk; other closed issues map to done. | Open/closed state plus a SecGuard comment. Accepted risk closes as `not_planned`; completion closes as `completed`. | Create, SecGuard-to-GitHub updates, GitHub-to-SecGuard signed webhook and scan reconciliation. |
| Jira | Configured project key and issue type; summary, Atlassian Document Format description and `secguard` label. | Status category `done` maps to completed unless the resolution is configured/recognised as not planned; other categories map to open. | Selects an available transition to `new` or `done`; prefers rejection-like transition for accepted risk and sets configured resolution when the transition supports it. | Create, SecGuard-to-Jira transitions, polling Jira state back during sync. |
| Azure DevOps | Configured project and work-item type; title, escaped HTML description and `SecGuard` tag. | Configured not-planned state maps to accepted risk; configured done state (plus Done/Closed/Resolved) maps to completed; otherwise open. | Configured open/done/not-planned state plus a work-item history comment. | Create, SecGuard-to-Azure updates, polling work-item state back during sync. |

Jira and Azure DevOps are implemented adapters, but their workflow status names and credentials are tenant-specific configuration. SecGuard does not create provider webhooks for those products in this release; their external changes are read on a sync opportunity. GitHub webhook signing and delivery ordering are specific to GitHub Issues.

## Consistency and loop prevention

- A ticket is reserved in the SecGuard record before the provider create call, preventing duplicate tickets from concurrent scans or clicks.
- Provider state is compared with the stored ticket state before any update is sent. A webhook that reflects a SecGuard-originated update therefore does not echo the same update back to the provider; a regression test verifies the provider receives no second write.
- GitHub webhook signatures are verified with the configured webhook secret.
- GitHub delivery IDs are recorded per ticket; duplicate deliveries are ignored.
- GitHub issue update timestamps are compared with the last accepted timestamp. Older events are ignored so delayed delivery cannot roll a ticket back to stale state.

## Retry and dead-letter policy

Transient provider failures are recorded on the ticket as a sanitized sync status. SecGuard retries on later sync opportunities with exponential delays of 30 seconds, 2 minutes, 8 minutes and 30 minutes. After five failed attempts the ticket is marked dead-lettered and automatic retries stop. The UI shows the attempt count, next retry time or dead-letter status.

The manual **Sync now** action and administrator-wide sync bypass the backoff and dead-letter stop, clear the prior error state, and attempt synchronization again. A successful provider read or write clears the stored sync error. The stored error contains an operation and generic provider-failure code, not raw provider response bodies or credentials.

## Operational limits

Automatic retries occur on subsequent SecGuard synchronization opportunities (for example, after a scan); SecGuard does not run a separate high-frequency retry worker. If no new scan occurs, use **Sync now** to retry immediately. Provider credentials remain server-side. A failed provider operation is visible in the finding's ticket panel and in the synchronization result returned by the API.
