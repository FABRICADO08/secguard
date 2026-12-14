# Hybrid applications and scan targets

## Application and target model

A hybrid application is one parent application with independent scan targets. Supported target types are:

- URL: a public HTTP(S) application endpoint.
- repository: a GitHub owner/repository with an installed, registered SecGuard workflow and GitHub write access for the signed-in user.
- Mendix: a native project/export identity whose scan is supplied as a normalized dump-mpr JSON document.
- OutSystems: an application/export identity whose scan is supplied as a supported normalized JSON document.

A parent retains its stable application ID. Each completed target analysis creates or references a separate child scan application, and the target retains the child application ID, the source target ID, status, provenance and bounded scan history. Findings stay in their source child record. A parent does not flatten, overwrite or re-key the target findings.

## Backwards compatibility

Existing URL-only and repository-only application records do not need a destructive migration. The target hydration layer infers a legacy target from the existing requested URL or repository name, preserving the original parent ID and timestamps. Existing repository scan history and commit/ref metadata are retained in the target's legacy last-scan provenance. New target fields are additive and default to empty when older application records are loaded. An absent `scan_targets` field triggers legacy hydration; an explicitly stored empty list remains empty, so deleting the last legacy target is durable and it cannot be inferred back on the next read.

When an additional target is added to a legacy application, its existing primary target is retained alongside the new target. The parent is then represented as Hybrid. Removing one target removes only that target link; its child scan remains an independent stored record. The application and other target histories are not deleted.

## Target state and orchestration

Each target records enabled state, a schedule policy, last scan, failure information, GitHub Actions URL when relevant, and the last 20 scan-history entries. In the application target manager, users can edit the display label and supported schedule, pause/resume, remove a target link, or run an individual target. URL targets can switch between daily (protected SecGuard scheduler) and manual execution. Repository targets show their installed GitHub Actions daily schedule as workflow-managed and do not expose an ineffective schedule override; model-export targets are manual-only. The **Scan all enabled targets** action requires a valid JSON export for every enabled Mendix and OutSystems target before dispatching the combined request; it identifies the target with missing or malformed input instead of silently skipping it. Disabled targets are excluded from that combined request. Application status is computed from enabled target states:

- Running if any enabled target is running.
- Completed if all enabled targets completed.
- Partial if any enabled target is partial or failed while other results remain.
- Failed only when every enabled target failed or is unsupported.
- Paused when targets exist but all are disabled.
- Pending when no target has run or no targets have been added.

A single target can be run with POST /api/applications/{application_id}/targets/{target_id}/scan. All enabled targets can be run with POST /api/applications/{application_id}/targets/scan. The all-target response includes each target result even when another target fails. Successful target records are not rolled back because a different target failed.

### Source-specific execution

- URL targets use the existing guarded discovery pipeline. The destination is checked against the server-side outbound-target policy before a request is made.
- GitHub repository targets use the existing registered, trusted SecGuard GitHub Actions workflow. Dispatch returns a workflow URL and running state. A later authenticated report upload links the uploaded child scan back to the matching parent target using the repository, commit and ref.
- Mendix and OutSystems targets use manually supplied model JSON. The API accepts the normalized model object under the model property. Native MPR/OML binaries are not accepted by this target UI; Mendix native MPR export is handled by the GitHub Action/MxBuild path. Model targets are deliberately not assigned a daily schedule.

### Daily scheduling

The central URL scheduler endpoint is POST /api/scan-targets/scheduled and requires the server's API token. It runs enabled URL targets configured with schedule=daily and records results independently. This repository's .github/workflows/secguard.yml invokes the endpoint from its daily UTC schedule and from manual workflow dispatch when the protected SECGUARD_API_TOKEN secret is configured. The workflow warns and skips the scheduler call when that secret is absent; that state must be fixed in repository Actions secrets before claiming a live schedule. Other SecGuard deployments must invoke the endpoint from their own protected scheduler. Repository targets are scheduled through their own registered GitHub Actions workflow, not by the SecGuard URL scheduler. Model-export targets remain manual because source export credentials/toolchains are platform- and customer-specific.

For self-hosted deployments, invoke the endpoint from the scheduler already operated by that deployment (for example, an Azure WebJob/Function or a protected Kubernetes CronJob). Do not expose the admin token in browser code, a public workflow log, or a repository variable. The scheduler should use HTTPS, a short-lived/rotatable token, a request timeout and one invocation per UTC day. SecGuard does not claim that a hosted scheduler is automatically provisioned by merely creating a target.

## Finding correlation policy

GET /api/applications/{application_id}/correlations returns conservative *candidate* relationships. A candidate requires the same normalized stable advisory identifier, package ecosystem and package name on at least two distinct targets. The returned members preserve target ID/type, child scan ID, finding ID, rule ID, platform, severity and location.

Correlation is descriptive only:
- Findings are not merged or deleted.
- No finding is suppressed as a duplicate.
- No new combined severity is calculated.
- Findings without stable advisory, ecosystem and package identity are not guessed into a group.
- Same-target duplicate findings are not cross-target correlations.
- Platform-specific model findings remain independent unless a future rule defines a safe, evidence-backed relationship.

## Security boundaries

Target management and result listing require an authenticated SecGuard user or a scan-scoped API identity. URL targets use the existing SSRF/outbound-host controls. Repository targets require that the signed-in GitHub user can write to the repository and that the repository is registered as trusted with a SecGuard workflow. Repository access is never inferred from a target label.

Model JSON is parsed through the platform's existing bounded model-analysis endpoint. Secrets and uploaded model contents are not copied into the parent target record. Child model results retain model/target provenance. Model exports may contain sensitive metadata, so deployments must apply their configured scan retention and access policies to child scan records.

## API reference

The complete endpoint schemas are in the repository OpenAPI document. Primary operations:

| Operation | Endpoint |
| --- | --- |
| Create hybrid parent | POST /api/hybrid-applications |
| List targets and status | GET /api/applications/{application_id}/targets |
| Add target | POST /api/applications/{application_id}/targets |
| Edit label/enabled/schedule | PATCH /api/applications/{application_id}/targets/{target_id} |
| Remove one target link | DELETE /api/applications/{application_id}/targets/{target_id} |
| Run one target | POST /api/applications/{application_id}/targets/{target_id}/scan |
| Run all enabled targets | POST /api/applications/{application_id}/targets/scan |
| Run daily URL targets | POST /api/scan-targets/scheduled |
| List correlation candidates | GET /api/applications/{application_id}/correlations |

The system overview and My Applications pages provide the hybrid-parent creation flow, target lifecycle controls, individual target status/history, child scan links and separate low-code health panel.
