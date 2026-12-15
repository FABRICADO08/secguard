# Secguard

Application security intelligence platform.

## Goal

Accept an authorized application URL, discover its technology and attack surface, perform generic security analysis, and provide deeper platform-specific analysis for Mendix and OutSystems models.

## Run

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m flask --app backend.app run --port 8000
```

Open `http://127.0.0.1:8000`.

To serve it with a production WSGI server:

```bash
.venv/bin/gunicorn backend.app:app --bind 0.0.0.0:$PORT --workers 1
```

With Postgres configured, rate-limit counters live in the `rate_limits` table. A single atomic Postgres upsert enforces the same fixed-window budget across workers and instances; do not use an in-process limiter for multi-worker production. Local development without Postgres uses an in-process limiter and should run with one worker (its budget is per process). In production, Postgres is mandatory for rate-limited endpoints: if it is absent or unavailable, requests fail closed with HTTP 503 and `Retry-After: 30`; SecGuard never silently downgrades to per-process limits. Backend selection is logged without connection strings or request payloads. CI runs the shared-budget test against a real ephemeral Postgres service; local developers can run it by setting `SECGUARD_TEST_POSTGRES_URL`.

For a deployment, set `SECGUARD_PRODUCTION=1`. SecGuard then refuses to start, naming each missing setting, unless GitHub sign-in, `SECGUARD_SECRET_KEY`, `SECGUARD_SECURE_COOKIES=1`, `SECGUARD_API_TOKEN` and Postgres are configured and `SECGUARD_ALLOW_PRIVATE_TARGETS` is off. Point the load balancer health check (Azure: **App Service → Monitoring → Health check**) at `GET /api/health/ready`, which answers 503 when storage cannot be reached; `GET /api/health` only confirms the process is up.

## Database

By default SecGuard stores scan results, findings and application names as JSON files under `data/` — no database is needed for local development.

Set `POSTGRES_URL` (or `DATABASE_URL`) to a Postgres connection string to persist them in a database instead. This is the recommended setup for a deployed instance, where the filesystem is ephemeral. [Neon](https://neon.tech) serverless Postgres works out of the box: create a project, copy the connection string (it already carries `sslmode=require`) into Azure Key Vault, then configure `POSTGRES_URL` as an App Service Key Vault reference under **App Service → Settings → Environment variables**. Enable the App Service managed identity and grant it only secret-read access to that vault:

```
POSTGRES_URL=postgresql://<user>:<password>@<host>.neon.tech/<database>?sslmode=require
```

The schema is created and upgraded automatically on first use. Core schema changes are numbered migrations in `backend/storage/db.py` (`MIGRATIONS`); applied versions are recorded in `schema_migrations`, and a Postgres advisory lock makes workers starting together migrate one at a time. A release refuses to use a database migrated by a newer release (`SchemaTooNew`), so roll back the database together with the code. Backup, restore and retention procedures are in [docs/operations.md](docs/operations.md). Switching between the file store and the database does not copy existing records — each store keeps its own data.

### Scan retention

Set `SECGUARD_SCAN_RETENTION_DAYS` to delete scans not updated for that many days. Each system (repository or URL) always keeps its newest scan, and deleting a scan also deletes its findings. The default, `0`, keeps everything. Inspect the effective settings with `GET /api/retention/policy` (administrator API key). Pruning runs only when invoked: `POST /api/retention/prune` (administrator API key; `?dry_run=1` previews without deleting) or `python -m backend.storage.retention [--days N] [--dry-run]`. Each run reports `completed`, `partial` or `disabled`, with candidate, deleted, legally-held and failed records; one failed deletion no longer aborts cleanup of other eligible scans. Partial API runs return HTTP 207 and are recorded as partial audit events. Active legal holds are checked under the per-application privacy lock and prevent deletion; held scans are reported separately. Each enabled prune run, including CLI and scheduled-worker runs, writes a `retention.prune` audit event with aggregate counts. Scheduled runs also purge expired signed-in sessions and pending OAuth state; `expired_sessions_deleted` is included in the audit metadata. Administrators can inspect paginated execution history with `GET /api/retention/runs`. To schedule it with GitHub Actions, copy [`integrations/github/secguard-retention-worker.yml`](integrations/github/secguard-retention-worker.yml) to `.github/workflows/secguard-retention-worker.yml` in the deployment repository and configure `SECGUARD_URL` and an administrator-scoped `SECGUARD_API_TOKEN` secret. It runs daily at 02:17 UTC; manual runs default to a dry run. GitHub schedules can be delayed, so use a server-side scheduler where precise timing is required. Keep the default `0` until the data owner approves the retention period.

## Logging and request IDs

Every response carries an `X-Request-ID` header. A caller's own ID is reused if it is 1–64 letters, digits, `.`, `_` or `-`; otherwise a new one is generated. Each request writes one access line (method, path, status, `duration_ms`); health checks are logged at `DEBUG` only. `SECGUARD_LOG_FORMAT=json` (the default with `SECGUARD_PRODUCTION=1`) writes one JSON object per line with `time`, `level`, `logger`, `message`, `request_id` and, for errors, `exception` and `stack`. Otherwise logs are plain text. Use `SECGUARD_LOG_LEVEL` to change the level (default `INFO`). Logs go to stderr, which App Service streams to **Log stream** and to Log Analytics. When OpenTelemetry is configured, scan counters distinguish completed, partial, failed, unsupported, cancelled and accepted outcomes by bounded scan type; repository duration uses the scanner's measured execution time, and request-derived scan correlation IDs are included in structured JSON request logs, while repository uploads retain their generated scan IDs. Ticket-sync background threads now emit generated job IDs, originating request IDs, start/terminal lifecycle events and bounded duration/outcome metrics. This thread-based task is still best-effort and can be lost on process restart; it is not the durable scan/job queue required for production scaling.

To send requests, dependencies and errors to Azure Application Insights, run `pip install azure-monitor-opentelemetry` and enable Application Insights on the App Service. Enabling it sets `APPLICATIONINSIGHTS_CONNECTION_STRING`, and SecGuard then calls `configure_azure_monitor` at startup. If the connection string is set but the package is missing, SecGuard logs a warning and keeps running.

## Durable background worker

Run the separate PostgreSQL-backed worker with `python -m backend.jobs.worker`. The initial handler moves ticket synchronisation out of web request processes when Postgres is enabled; configure the bounded `SECGUARD_WORKER_*` settings and supervise the worker as a separate process. See the [worker runtime and deployment gates](docs/operations/background-worker.md). URL, Mendix, OutSystems, hybrid and repository scans are not yet dispatched to this worker; do not treat the queue foundation as completion of Phase 5 issue #124.

## Durable scan job queue

The PostgreSQL-backed queue exposes authenticated `POST /api/jobs/url-scan`, `GET /api/jobs/{job_id}` and `POST /api/jobs/{job_id}/cancel` endpoints. Run the separate URL-discovery worker with `python -m backend.jobs.worker`; it renews leases, revalidates target policy, retries transient failures and persists scan results before marking a job terminal. Credential-like query parameters are rejected from queued URLs. The worker currently handles URL discovery only; model-worker integration, GitHub Actions handoff, UI progress and staging load/restart gates remain open. See [durable queue operations](docs/operations/durable-job-queue.md).

## Privacy deletion status

Application deletion accepts an idempotency request ID. Administrators can inspect its durable lifecycle with `GET /api/privacy/deletions/{request_id}`, including the affected application, current state, failed cleanup steps and event timeline. Export the complete append-only tombstone register with `GET /api/privacy/deletions/export` for backup and restore replay.

## Audit log

SecGuard records security- and business-significant state changes, denied operations, GitHub sign-in callbacks and audit exports. Events use the `secguard.audit.v1` schema with actor, action, target, timestamp, outcome, request/correlation ID and allow-listed metadata. Request bodies, query strings, authorization headers, tokens, webhook secrets and raw scanner evidence are never stored. Postgres rejects row UPDATE/DELETE and table TRUNCATE; the file backend is append-only through the application.
Plain-text and JSON telemetry formatters additionally redact common bearer credentials, token/password assignments, contact and identity fields, direct email addresses, URL user-info and exception-stack occurrences before log output.

Administrators can search `GET /api/audit` or export `GET /api/audit.json` and `GET /api/audit.csv`. All support ISO-8601 `from`/`to`, actor/action/target/outcome filters and bounded limit/offset pagination. JSON exports include schema, filters, pagination totals and SHA-256 integrity metadata; CSV exports include equivalent `X-SecGuard-Audit-*` headers and neutralize spreadsheet formulas. Export requests are themselves audited. See the [audit event matrix](docs/security/audit-event-matrix.md) for event coverage, schema, redaction and access policy.

## Scan coverage and limitations

SecGuard reports analysis coverage separately from findings. A `completed` result is limited to the explicitly supported input and analyzer scope; unsupported formats, unresolved dependency versions, unavailable advisory data, inaccessible inputs and safety-limit skips must not be interpreted as clean. Review the [versioned application scan coverage matrix](docs/scan-coverage-matrix.md) and its linked package, source-security, IaC, Mendix, OutSystems and hybrid-platform specifications before relying on a scan result. The matrix documents current exclusions and semantic boundaries; comprehensive per-input coverage accounting remains tracked in [Phase 5 issue #458](https://github.com/FABRICADO08/secguard/issues/458).

The scheduled retention operation also purges expired sessions and records persisted run history; administrators can inspect the latest executions through `GET /api/retention/runs`.

URL scans expose `application.attack_surface.coverage`: failed pages, queued pages left unscanned and discovered links omitted by the crawl budget are reported, and known gaps mark the scan `partial` rather than fully analysed. Repository source coverage reports eligible, analysed, not-applicable and skipped file counts, unreadable-input errors, MPK archive-member coverage and intentional traversal exclusions; the Scan coverage panel shows bounded path-level diagnostics.

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests --cov=backend --cov-branch --cov-report=term-missing:skip-covered
```

The test-to-subsystem and repository-ecosystem coverage map is maintained in [docs/testing-matrix.md](docs/testing-matrix.md). CI prints backend branch coverage on every pull request; the report is currently informational while a measured baseline is established.

The **CI** workflow runs the tests and the self-scan (`python -m backend.repository scan . --offline`, which must report no findings) on every pull request and push to main, and the Azure deploy workflow runs the tests before it deploys. Make **CI / test** a required status check on `main` (**Settings → Rules → Rulesets**) so a failing PR cannot merge.

## GitHub application monitoring

Sign in with GitHub, open **My Applications**, and add each repository with its HTTPS URL (for example, `https://github.com/owner/repository`). SecGuard checks that the signed-in account can write to the repository and stores the registration against that GitHub login. Your portfolio shows only the repositories you register, plus read-only applications granted through team membership.

When you add a repository, SecGuard reads its actual GitHub default branch and creates `.github/workflows/secguard.yml` if the file is absent. It does not overwrite an existing workflow. The installed workflow enables a daily schedule at **06:00 UTC (08:00 South Africa time)**, `workflow_dispatch` for manual scans and a push trigger. Only the configured default branch uploads results to SecGuard; pull-request and feature-branch scans do not upload into the portfolio. Registration immediately dispatches the first scan; later scans run daily or when you select **Run scan**. Report uploads authenticate through GitHub Actions OIDC: SecGuard trusts only registered repositories, their recorded default branch and the installed `secguard.yml` workflow. No `SECGUARD_API_TOKEN` repository secret or manual per-repository secret setup is required. GitHub OAuth must include `repo workflow read:user`; if `SECGUARD_GITHUB_SCOPES` is explicitly set in Azure, update it to include `workflow`, then sign out and sign in again to grant the new permission. New sign-ins also persist the immutable numeric GitHub user ID separately from the mutable login name; existing sessions remain compatible with an unset ID until the next sign-in. Successful GitHub sign-in and logout lifecycle events are recorded in the append-only audit log with the immutable subject ID and request correlation ID; tokens and login names are excluded. Authenticated users can revoke every server-side session for their immutable GitHub subject with `POST /auth/github/sessions/revoke-all`; the endpoint clears the current cookie and records the revocation event. Legacy sessions without an immutable subject can revoke only themselves. Removing an application from your SecGuard portfolio also removes its OIDC upload trust; it does not delete the GitHub repository.

Before a manual **Run scan**, SecGuard reads that repository's current `.github/workflows/secguard.yml`. It safely updates only known legacy SecGuard and checkout action pins, preserving all other workflow content, then verifies the daily schedule, manual trigger, OIDC upload permission and default-branch checkout before dispatching. If required capabilities are missing, the UI receives a workflow-not-ready explanation instead of a false success. In **Manage systems**, **Refresh scan workflows** applies the same safe migration to all registered repositories in batches, so older scheduled workflows can be upgraded together. The current action retries transient network timeouts and connection resets, minting a fresh short-lived GitHub OIDC token for every retry. The composite Action checks the complete Git history by default for removed-secret detection (bounded to 1,000 commits and 120 seconds); setting `skip-history: true` is an explicit opt-out and marks scan coverage partial. Upload retries are idempotent: duplicate requests are serialized across workers, and when the server committed a report but its response was lost, replaying the exact report does not create duplicate scan-history entries or repeat notification side effects.

To require SecGuard on pull requests, install the separate [SecGuard PR workflow](integrations/github/secguard-pr.yml) and follow the [branch-protection and required-check setup guide](docs/integrations/github/branch-protection.md). The automatically installed daily workflow runs from the repository default branch; only default-branch results upload to the portfolio.

## Documentation

- [GitHub branch protection and required SecGuard checks](docs/integrations/github/branch-protection.md) explains the PR workflow, required check name, least-privilege permissions, fork behaviour and check diagnostics.
- [SecGuard CLI](docs/cli.md) documents local scanning, baseline gates, secure upload, installation and release verification.

- [Architecture and scan data flow](docs/architecture.md)
- [Versioned application scan coverage matrix](docs/scan-coverage-matrix.md)
- [Mendix security analysis coverage](docs/mendix-security-coverage.md)
- [OutSystems export and model coverage](docs/platforms/outsystems-phase4.md)
- [Live rule catalogue and rule-authoring guidance](docs/rule-catalogue.md)
- [Source-security language coverage and analysis limits](docs/security/code-analysis-coverage.md)
- [Repository scan coverage and completeness contract](docs/security/code-analysis-coverage.md)
- [Recommendation actionability, priority, safe-fix and verification contract](docs/recommendation-quality.md)
- [Contributor setup and pull-request checklist](docs/contributing.md)
- [Production deployment and rollback](docs/deployment.md)
- [Operations: backup, restore, retention and deletion](docs/operations.md)
- [Production observability indicators, health semantics and alert response](docs/operations/observability.md)
The observability guide documents starting alert thresholds, owner roles and response steps; Azure Monitor alert provisioning and named deployment on-call contacts remain explicit rollout tasks.
- [UI accessibility and responsive review](docs/ui/accessibility-review.md)
- [Advisory cache freshness and invalidation](docs/operations/advisory-cache.md)
- [Test and coverage matrix](docs/testing-matrix.md)
- [SecGuard threat model](docs/security/threat-model.md)
- [Secrets management and rotation](docs/security/secrets-management.md)
- [Dependency and workflow supply-chain policy](docs/security/dependency-management.md)
- [Locked dependency CVE audit and exception policy](docs/security/dependency-audit.md)
- [Security response process](docs/security/response.md)
- [SecGuard CycloneDX SBOM](docs/security/sbom.md)
- [Vulnerability disclosure policy](SECURITY.md)

## Roadmap

Work is tracked as GitHub issues, grouped by phase and modelled on a Sigrid-style portfolio platform (one comparable rating per system, change over time, targets teams own).

| Phase | Theme | Issues |
| --- | --- | --- |
| 0 | Stabilise and harden (CI-gated deploy, route security review, OpenAPI sync, lint, browser smoke tests) | [#134](https://github.com/FABRICADO08/secguard/issues/134), [#202](https://github.com/FABRICADO08/secguard/issues/202)–[#206](https://github.com/FABRICADO08/secguard/issues/206) |
| 1 | Scanning depth and one trustworthy score | [#96](https://github.com/FABRICADO08/secguard/issues/96)–[#101](https://github.com/FABRICADO08/secguard/issues/101), [#135](https://github.com/FABRICADO08/secguard/issues/135)–[#142](https://github.com/FABRICADO08/secguard/issues/142) |
| 2 | Portfolio, objectives and maintainability | [#102](https://github.com/FABRICADO08/secguard/issues/102)–[#108](https://github.com/FABRICADO08/secguard/issues/108), [#143](https://github.com/FABRICADO08/secguard/issues/143), [#207](https://github.com/FABRICADO08/secguard/issues/207), [#208](https://github.com/FABRICADO08/secguard/issues/208) |
| 3 | Delta gates, CLI, tickets and config file | [#109](https://github.com/FABRICADO08/secguard/issues/109)–[#114](https://github.com/FABRICADO08/secguard/issues/114), [#144](https://github.com/FABRICADO08/secguard/issues/144), [#209](https://github.com/FABRICADO08/secguard/issues/209) |
| 4 | Mendix and OutSystems as first-class platforms | [#115](https://github.com/FABRICADO08/secguard/issues/115)–[#118](https://github.com/FABRICADO08/secguard/issues/118), [#145](https://github.com/FABRICADO08/secguard/issues/145) |
| 5 | Scale, enterprise and interface redesign | [#119](https://github.com/FABRICADO08/secguard/issues/119)–[#124](https://github.com/FABRICADO08/secguard/issues/124), [#458](https://github.com/FABRICADO08/secguard/issues/458) scan completeness, [#210](https://github.com/FABRICADO08/secguard/issues/210)–[#213](https://github.com/FABRICADO08/secguard/issues/213) |
| 6 | Architecture, benchmarking, AI assist and public API | [#125](https://github.com/FABRICADO08/secguard/issues/125), [#126](https://github.com/FABRICADO08/secguard/issues/126), [#129](https://github.com/FABRICADO08/secguard/issues/129)–[#132](https://github.com/FABRICADO08/secguard/issues/132), [#214](https://github.com/FABRICADO08/secguard/issues/214) |

The Portfolio home is the single portfolio overview: it owns the ranked system list, portfolio rating and trend, objective status, and add-system workflow. The former `/applications.html` URL redirects to `/dashboard.html#add-system`. Repository administration, objective editing and team administration remain available at `/manage-systems.html`; they no longer create a second portfolio overview.

The interface redesign starts with an approved mock-up ([#210](https://github.com/FABRICADO08/secguard/issues/210)); the other Phase 5 UI issues depend on it.

### Phase 4 delivery status — complete

Phase 4 implementation and acceptance evidence are merged into `main`. The work landed through [PR #420](https://github.com/FABRICADO08/secguard/pull/420), with regression corrections in [PR #424](https://github.com/FABRICADO08/secguard/pull/424). Both CodeQL action updates were merged together in [PR #423](https://github.com/FABRICADO08/secguard/pull/423) and [PR #422](https://github.com/FABRICADO08/secguard/pull/422), leaving `init` and `analyze` pinned to the same immutable v4.39.6 commit. All five Phase 4 delivery issues (#115, #116, #117, #118 and #145) are closed with evidence comments linked from their issue discussions.

| Issue | Delivered capability | Acceptance evidence |
| --- | --- | --- |
| [#115 Mendix platform integration](https://github.com/FABRICADO08/secguard/issues/115) | Native `.mpr` detection, Studio Pro version discovery (10.0.0+), bounded MxBuild export, model-element findings, provenance and explicit partial/failure diagnostics. | Detector/MxBuild/model tests, ingestion tests, documented Cloud/Private Platform security boundaries, and 14/14 real-repository compatibility jobs passing. |
| [#116 OutSystems platform integration](https://github.com/FABRICADO08/secguard/issues/116) | Versioned normalized JSON export contract, parser diagnostics, model-level evidence and actionable rules; LifeTime feasibility and least-privilege requirements documented. | Valid, partial, malformed and unsupported-format parser/API tests; UI onboarding and export guidance. Native `.oml` parsing and a live LifeTime connector are explicitly not claimed. |
| [#117 Hybrid applications](https://github.com/FABRICADO08/secguard/issues/117) | One application can hold URL, repository, Mendix and OutSystems targets with independent lifecycle, history, provenance and findings. | API/browser tests cover legacy records, individual and all-target scans, partial failures, protected daily URL scheduling, repository workflow dispatch and advisory-only correlation. |
| [#118 Low-code health](https://github.com/FABRICADO08/secguard/issues/118) | Evidence-based model-security, coverage and platform-compatibility dimensions, partial/unavailable states, comparable groups, remediation and PDF/UI presentation. | Mendix/OutSystems source-evidence, incomplete coverage, unsupported versions, calibration, boundary, clamping and reporting tests. |
| [#145 Mendix GitHub Action](https://github.com/FABRICADO08/secguard/issues/145) | Composite Action detects supported MPRs, selects compatible MxBuild, bounds exports, retains diagnostics and passes model findings through the authenticated repository-report pipeline. | Action/MxBuild/ingestion/OIDC tests and [real Mendix compatibility run #49291707138](https://github.com/FABRICADO08/secguard/actions/runs/49291707138), with 14/14 jobs successful. |

Mendix model analysis supports Studio Pro **10.0.0 and later**. For supported versions where the matching MxBuild export command is unavailable, the Action uses the documented compatibility exporter for early 10.x projects. Missing tooling, unreadable versions, failed exports and incomplete coverage remain partial/not-analysed outcomes, never clean scans. Mendix Cloud and Mendix on Kubernetes have separate platform APIs; the Kubernetes app-metadata read scope currently requires a deployment-write permission, so neither connector is enabled by default. OutSystems support in this phase is the documented JSON export contract; native `.oml` parsing and a live LifeTime connector are not claimed as implemented.

Hybrid repository targets are triggered through their registered GitHub workflow and report back asynchronously. The bundled SecGuard workflow calls the protected scheduled-target endpoint on its daily schedule and on manual `workflow_dispatch` to run enabled daily URL targets; repository schedules remain owned by their registered repository workflows. Model-export targets are manual. Correlation groups are advisory candidates based on exact advisory/component identity; findings retain their own target and scan records and are never suppressed or severity-merged.

Implementation notes and boundaries: [Mendix Phase 4](docs/platforms/mendix-phase4.md), [OutSystems Phase 4](docs/platforms/outsystems-phase4.md), [hybrid target lifecycle and correlation](docs/platforms/hybrid-applications.md), and [low-code health scoring](docs/platforms/low-code-health.md).

#### Current Phase 4 verification notes — 14 December 2026

- Main-branch CI, unit/integration tests, Playwright browser smoke tests, dependency-lock audit, SBOM, secret scanning, CodeQL (Python and JavaScript/TypeScript), compile and PostgreSQL restore drill all passed on commit `7c89adbc6efe53bc2b187b5fc1434f48e420c96b`.
- The 14-job real Mendix compatibility matrix passed in full.
- Both CodeQL action steps now use the same immutable v4.39.6 pin. All Phase 4 pull requests are merged, GitHub reports no open pull requests, and branch cleanup leaves only `main`.
- Hybrid schedule endpoint authentication and target-selection behavior are covered by automated tests. The successful scheduled run available during this verification used an older workflow revision and predates the current daily hybrid-scheduler step; a post-release production invocation is therefore **not claimed**.
- The Azure App Service deployment workflow returned `startup_failure` before exposing any job logs on this commit. This is an operational deployment verification gap, not evidence that an application startup or health-probe step ran and failed. Production deployment should be revalidated separately.
- Mendix Cloud/Private Platform and OutSystems LifeTime connectors remain documented feasibility boundaries; no unimplemented live connector is represented as delivered.

The implementation status in this section is backed by the closed Phase 4 issue discussions and the linked test/workflow evidence; merging alone is not treated as acceptance evidence.
## API

| Endpoint | Description |
| --- | --- |
| `GET /api/health` | Service status. |
| `GET /api/reports/portfolio-evidence.zip` | Integrity-verifiable evidence archive for visible portfolio systems (optional `application_id`, `from` and `to` filters). |
| `POST /api/discover` | Discover, analyze and store an authorized application. Authenticated, rate limited. |
| `POST /api/mendix/analyze` | Analyze a Mendix model export. Authenticated, rate limited. |
| `POST /api/outsystems/analyze` | Analyze an OutSystems application export. Authenticated, rate limited. |
| `POST /api/hybrid-applications` | Create a parent application for independent URL, GitHub repository and low-code model scan targets. |
| `GET/POST /api/applications/<id>/targets` | List or add a URL, repository, Mendix or OutSystems scan target. |
| `PATCH/DELETE /api/applications/<id>/targets/<target_id>` | Pause/resume, rename, change supported schedule, or remove a target without deleting its child scan history. |
| `POST /api/applications/<id>/targets/<target_id>/scan` | Run one enabled target; repository runs dispatch the registered workflow and model runs accept the exported JSON document. |
| `POST /api/applications/<id>/targets/scan` | Run every enabled target and retain partial success and per-target failures independently. |
| `GET /api/applications/<id>/correlations` | Return cross-target advisory correlation candidates without merging or suppressing findings. |
| `POST /api/scan-targets/scheduled` | Run enabled daily URL targets using the protected scheduler token; repository schedules remain in GitHub Actions. |
| `DELETE /api/applications/<id>` | Delete a stored application and its findings. Authenticated. |
| `GET /api/repositories` | Registered repository portfolio, latest scan summaries and aggregated security, open-source, maintainability and overall health with measurement status. |
| `GET /api/applications` | Stored applications with their risk summary. |
| `GET /api/applications/<id>` | Full application record. |
| `GET /api/applications/<id>/findings` | Findings, filterable by `severity`, `category`, `platform` and `rule_id`. |
| `GET /api/applications/<id>/findings/<finding_id>` | A single finding. |
| `GET /api/portfolio/summary` | Systems, severity deltas, new/existing/resolved activity and the monthly trend across all scans. |
| `GET /api/applications/<id>/fix-pull-request` | The upgrades a fix pull request would make: every vulnerable direct dependency pinned in a `requirements*.txt` file (`==`) or declared in `package.json` (exact, `^` or `~`), moved to the smallest release that clears every known advisory, preferring one within the current major version. |
| `POST /api/applications/<id>/fix-pull-request` | Open that pull request on the application's GitHub repository as the signed-in user (needs write access): one branch `secguard/upgrade-vulnerable-<scan>`, one commit per manifest, edited as the manifest is on the default branch now. Declarations that changed since the scan are left alone. |
| `GET /api/portfolio/open-source` | Third-party libraries across the latest scan of every visible GitHub-connected system: usages per system and version, advisories, version lag and the most restrictive licence, plus per-system open source totals. |
| `GET /api/rules` | Catalogue of the rules the engine evaluates. |
| `GET /api/objectives` | Portfolio objectives and whether the caller may change them. |
| `GET /api/objective-records` | Governed portfolio/system objectives, owner, due date, status, source scan and audit history. |
| `POST/PATCH /api/objective-records` | Create or update a governed objective; `POST /{id}/retire` retires it without deleting history. |
| `POST /api/objective-gates/evaluate` | Machine-readable PR gate decision; rejects stale or incomplete scan evidence. |
| `PUT /api/objectives` | Change the objectives. Administrators only. |
| `POST /api/repository/scans` | Store a report from the repository scanner (GitHub Action or CLI). Authenticated, rate limited. |
| `GET /api/applications/<id>/sbom?format=cyclonedx\|spdx` | SBOM of a scanned repository. |
| `GET /api/applications/<id>/quality` | Maintainability metrics, hotspots, quality findings and the health score. |
| `GET /api/applications/<id>/health-history` | Chronological per-scan health scores, positive signals, negative drivers, coverage limitations and commit provenance. |

## Interface

The frontend is a static application served from the Flask root. Every page renders the same shell — an icon rail for the Portfolio and System scopes, a contextual navigation drawer, breadcrumbs and a reporting-period selector — and adapts from a phone to a desktop monitor: the drawer becomes an overlay below 1024px and data tables restack as cards below 720px.

| Page | Description |
| --- | --- |
| `/dashboard.html` | Portfolio overview: system count, findings, critical+high and the average rating, plus the systems table. |
| `/portfolio-security.html` | Findings per month (new, existing, resolved), the portfolio severity split and the systems ranking with CSV export. |
| `/portfolio-open-source.html` | Open source health across the portfolio: every third-party library from the latest scan of each GitHub-connected system, the systems and versions that use it, its advisories, version lag and licence, filterable by vulnerable, outdated or licence-risk libraries, with CSV export; plus each system's open source rating, vulnerable and outdated library counts and libyears. |
| `/index.html` | Start a scan of one of your GitHub-connected applications (Mendix projects in the repository are analysed by that scan), or upload an OutSystems model export. URL scans and Mendix uploads remain available through `POST /api/discover` and `POST /api/mendix/analyze`. |
| `/application.html` | System overview: metadata, scan metrics, attack-surface counts, technologies and scan history. |
| `/application-health.html` | Per-application quality workspace with explainable security, open-source, maintainability and overall scores, positive/negative contributors, scan-coverage limitations and chronological score history, alongside dependency and code-quality details. Navigation retains the selected application context. |
| `/system-security.html` | System security: rating, severity split with deltas against the previous scan, activity, findings grouped by OWASP Top 10, category, severity or platform, and prioritized remediation actions with verification steps. |
| `/findings.html` | All findings of a system, or one group of the chosen grouping. |
| `/finding-detail.html` | A single finding with its evidence, actionable/unavailable guidance, priority rationale, verification steps and references. |
| `/attack-surface.html` | Pages, endpoints, forms, scripts, exposed paths and disclosed libraries. |
| `/settings.html` | API token used for the authenticated endpoints, and service health. |

Repeated scans of the same target are separate records; the portfolio views fold them into one system so the latest scan can be compared with its predecessor.

## Analysis pipeline

`POST /api/discover` fetches the target, crawls same-origin pages, reads `robots.txt` and any sitemap it declares, mines same-origin JavaScript for endpoints and secrets, probes common API and sensitive paths, sends an inert reflection marker through GET parameters, inspects the TLS endpoint when the target is HTTPS, then runs the rule engine over the collected evidence.

The TLS inspection handshakes with the host directly: it records the negotiated protocol and cipher, whether the chain validates, the certificate subject/issuer and its expiry, and which protocol versions the server still accepts. Legacy versions are offered with the local security level lowered so a current OpenSSL build does not make a server that still speaks them look clean; versions the local build cannot offer at all are listed under `untested_protocols` rather than counted as refused. Each handshake goes to an address that passed the target policy, so it cannot be redirected to an internal host by a second DNS answer.

Component versions are read from whatever the target discloses — versioned script filenames and CDN paths, the banners libraries print into the page or into a served bundle, and `Server`/`X-Powered-By` headers — and matched against `backend/knowledge/advisories.py`, a small hand-checked set where every entry names a public advisory and the release that fixed it. A version at or above the fixed release clears the advisory; a release line that no longer receives fixes at all is reported separately, because the risk there is the absence of future patches rather than a specific CVE.

The reflection probe is the only active input test: it appends `"'<>` plus a random marker to a GET parameter and reports how the value comes back. It never touches POST forms, so a scan cannot create or modify data on the target.

A target whose certificate does not validate cannot be fetched, but that failure is itself the finding, so the scan is still recorded from the TLS diagnosis alone: the application is saved with status `certificate_rejected`, carries only its `tls` attack surface, and the response reports `"partial": true` alongside the certificate error. Any other connection failure is still a `502`.

- `backend/discovery/` — fetching, crawling, robots/sitemap reading, script mining, reflection probing, technology and endpoint discovery.
- `backend/scanners/` — active path probing with soft-404 baselining.
- `backend/rules/` — the rule engine and the generic rule packs (transport, headers, content security policy, CORS, client-side secrets, cookies, forms, API, exposure, dependencies).
- `backend/knowledge/` — the advisory and end-of-life dataset component versions are matched against.
- `backend/risk/` — severity and confidence normalisation, per-finding and aggregate scoring.
- `backend/recommendations/` — remediation grouped per rule.
- `backend/platforms/mendix/` — Mendix model parsing and security analysis.
- `backend/platforms/outsystems/` — OutSystems export parsing and security analysis.

Findings are normalised (rule id, severity, confidence, category, CWE, OWASP, evidence, location) and stored next to the application record under `data/applications/<id>/`.

### OutSystems export format

`POST /api/outsystems/analyze` accepts the normalized OutSystems model JSON contract (legacy unversioned, formatVersion 1 or 1.0); it does not parse native `.oml` files. Analysis covers role-aware screens/entities, exposed REST/SOAP operations, consumed REST/SOAP endpoints, Advanced SQL inline parameters and secret-safe site properties. Anonymous reads of sensitive public entity fields and credential-shaped defaults under neutral property names are reported with tentative confidence and redacted evidence. Partial exports are marked `partial`, unsupported versions are rejected, and consumed endpoint user-info/query/fragment data is redacted before findings or model summaries are stored. See [OutSystems coverage and format support](docs/outsystems-security-coverage.md) and `tests/fixtures/outsystems_model.json` for examples.

```json
{
  "name": "CustomerPortal",
  "modules": [
    {
      "name": "CustomerPortal",
      "roles": ["Customer"],
      "entities": [
        {
          "name": "Customer",
          "public": true,
          "exposeReadOnly": false,
          "attributes": [{"name": "Email", "isEncrypted": false}]
        }
      ],
      "screens": [{"name": "Login", "anonymous": true, "roles": []}],
      "exposedRestApis": [
        {
          "name": "CustomerApi",
          "authentication": "None",
          "methods": [{"name": "ListCustomers", "httpMethod": "GET"}]
        }
      ],
      "consumedRestApis": [{"name": "BillingApi", "baseUrl": "http://..."}],
      "siteProperties": [{"name": "BillingApiKey", "defaultValue": "..."}],
      "queries": [{"name": "SearchCustomers", "expandInline": ["OrderBy"]}]
    }
  ]
}
```

| Rule | Detects |
| --- | --- |
| `OSSEC-101` | Screen reachable without a role. |
| `OSSEC-102` | Exposed REST method with no authentication or roles. |
| `OSSEC-103` | Public entity that consuming modules can write to. |
| `OSSEC-104` | Site property shipping a secret as its default value. |
| `OSSEC-105` | Sensitive attribute stored unencrypted. |
| `OSSEC-106` | Advanced SQL expanding a parameter inline. |
| `OSSEC-107` | Consumed API called over plain HTTP. |

### Generic rule packs

| Rule | Detects |
| --- | --- |
| `GEN-HDR-*` | Missing or weak security headers, wildcard CORS. |
| `GEN-CSP-001` | Script sources allowing `'unsafe-inline'` or `'unsafe-eval'`, unless a nonce or hash neutralises them. |
| `GEN-CSP-002` | Script sources allowing any origin (`*`, `http:`, `https:`, `data:`). |
| `GEN-CSP-003` | Policy without `object-src`, `base-uri` or `frame-ancestors` and no `default-src` to fall back on. |
| `GEN-CORS-001` | `Access-Control-Allow-Origin: null`. |
| `GEN-CORS-002` | State-changing methods allowed from any origin. |
| `GEN-JS-001` | Credentials embedded in inline scripts, reported redacted. |
| `GEN-JS-002` | Source map referenced by the page. |
| `GEN-JS-003` | Credentials found in a served JavaScript file, reported redacted. |
| `GEN-JS-004` | Source map referenced by a served JavaScript bundle. |
| `GEN-INP-001` | GET parameter reflected with its quotes and angle brackets intact. |
| `GEN-TLS-001` to `GEN-TLS-003` | Plain HTTP, missing HTTPS redirect, mixed content. |
| `GEN-TLS-004` | Deprecated protocol version still accepted (TLS 1.1 or below). |
| `GEN-TLS-005` | Weak or export-grade cipher suite negotiated. |
| `GEN-TLS-006` | Certificate expired, or expiring within 30 days. |
| `GEN-TLS-007` | Certificate chain does not validate (self-signed, incomplete or wrong name). |
| `GEN-SES-001` to `GEN-SES-003` | Cookies missing `Secure`, `HttpOnly` or a `SameSite` policy. |
| `GEN-SES-004` | Session cookie persisted to disk through an expiry date. |
| `GEN-SES-005` | Cookie scoped to a parent domain and shared with every subdomain. |
| `GEN-AUTH-001` to `GEN-AUTH-003` | Credentials over plain HTTP, missing CSRF token, password autocomplete. |
| `GEN-AUTH-004` | HTTP Basic authentication challenge. |
| `GEN-AUTHZ-001`, `GEN-CFG-001` | Unauthenticated admin interfaces and exposed sensitive paths. |
| `GEN-API-*` | Exposed API documentation, unauthenticated endpoints, exposed GraphQL. |
| `GEN-INF-001`, `GEN-INF-002` | Server banner disclosure, directory listing. |
| `GEN-INF-004` | `robots.txt` disallowing administrative or internal paths. |
| `GEN-DEP-001` | Disclosed component version listed as vulnerable by a public advisory. |
| `GEN-DEP-002` | Component release line that no longer receives security fixes. |

## Repository scanning

`python -m backend.repository scan <path>` analyses a checked-out repository:

- **Dependencies** from `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `Pipfile.lock`, `package.json`, `package-lock.json`, `go.mod`, `pom.xml`, `composer.lock`, `Gemfile.lock`, .NET (`*.csproj`/`*.fsproj`/`*.vbproj`, `Directory.Packages.props`, `packages.config`, `packages.lock.json`), Gradle (`build.gradle[.kts]`, `libs.versions.toml`, `gradle.lockfile`), Rust (`Cargo.toml`, `Cargo.lock`), Dart/Flutter (`pubspec.yaml`, `pubspec.lock`), Swift (`Package.swift`, `Package.resolved`) and CocoaPods (`Podfile`, `Podfile.lock`). Latest-version and maintenance data also come from NuGet, crates.io and pub.dev. Without a lockfile, a ranged dependency is checked as the newest release its range allows.
- **Known vulnerabilities** from [OSV](https://osv.dev), one finding per advisory (aliases merged), with the smallest upgrade that clears every advisory and whether it crosses a major version.
- **Reachability**: advisories against packages your own code never imports are reported with `tentative` confidence. Imports are read from Python, JavaScript/TypeScript, Go, C#/F#/VB/Razor (NuGet), Java/Kotlin/Scala/Groovy (Maven and Gradle), Rust (crates.io), Dart (Pub) and Swift/Objective-C (Swift packages and CocoaPods).
- **Supply chain**: deprecated, unmaintained (no release for 2+ years) and archived packages, packages with exactly one registry maintainer, typo-squats of popular packages (npm, PyPI, RubyGems, NuGet, Maven, crates.io, Pub, Swift packages and CocoaPods), and brand-new rarely downloaded packages.
- **Licences**: SPDX expressions are classified (permissive, weak/strong/network copyleft, non-commercial) and compared with the project's own licence; `GPL OR commercial` dual licensing is flagged.
- **Freshness**: major/minor versions behind the latest release, libyears and a freshness index.
- **Code security** (`REPO-SEC-*`): your own code is checked for SQL, OS command and code injection, unsafe deserialization, disabled TLS verification and debug mode (Python through its syntax tree; JavaScript/TypeScript, Java/Kotlin/Scala, C#, Go, PHP and Ruby through line patterns), plus provider credential patterns and high-entropy candidates in source/config files. Candidate detection also checks bounded Base64, hex and URL-decoded forms; reports contain only redacted evidence and a stable fingerprint. Entropy thresholds and repository/organisation custom patterns are configured through `.secguard/secrets.json` or `SECGUARD_SECRET_CONFIG_JSON`. Git-history scanning is opt-in with `--history` or `history.enabled: true`, bounded to 1,000 commits and 120 seconds; `--no-history` explicitly disables it. Test directories are skipped. Generic `nosec` and `secguard-ignore` comments do not suppress secret findings; secret suppressions require an expiry date and a rationale of at least ten characters.
- **Infrastructure and CI configuration** (`REPO-IAC-*`): Dockerfiles (root user, unpinned base images, secrets in `ENV`/`ARG`, `curl | sh` and unchecked `ADD` downloads), Kubernetes workloads (privileged or host-namespace access, `hostPath`, root containers, missing resource limits), Terraform (public buckets and storage accounts, SSH/RDP open to `0.0.0.0/0` on AWS, Azure and GCP, publicly accessible databases, disabled encryption at rest) and GitHub Actions workflows (missing or `write-all` token permissions, `pull_request_target` jobs that check out the PR, `${{ github.event... }}` script injection in `run:` steps, third-party actions not pinned to a commit SHA). These findings count towards the security score; `secguard-ignore`/`nosec` on the line suppresses one.
- **Code quality**: cyclomatic and cognitive complexity, long functions, many parameters, oversized classes/files, unused imports and variables, unreachable code, duplicated blocks, docstring and type-annotation coverage, missing README or API specification. Complexity hotspots omit recognized test paths and Python test functions/classes. Add custom repository-relative glob patterns with `--test-path-pattern 'checks/*.py'` (repeat the option as needed); matching is case-sensitive and `*` can cross directory separators. These filters affect hotspots only, not other quality metrics or findings.
- **Refactoring candidates**: complexity hotspots ranked by estimated maintainability gain per effort. Each estimate independently models reducing one Python function's cyclomatic complexity to 5 without changing its size; effort is a planning heuristic of 30 minutes per started 10 complexity points above 5, with an eight-hour working day. Estimates are not guarantees, cannot be added as rating gains, and exclude non-Python units and recognized test code. Older scans need a new scan to provide a plan.
- **Health**: security, open-source and maintainability scores (0-100), an overall A-F grade and a star rating.

Outputs: a JSON report, SARIF for GitHub code scanning, CycloneDX 1.5 and SPDX 2.3 SBOMs. `--offline` skips registry and advisory lookups; `--fail-on high` fails the run on high or critical findings.

### GitHub Action

Copy `integrations/github/secguard.yml` to `.github/workflows/secguard.yml` in each repository. It scans every day at 06:00 UTC (adjust the cron for your timezone), on every push to the default branch, so alerts for fixed code close as soon as the fix merges, on every pull request, and on demand from **Actions > SecGuard > Run workflow**. Each run:

1. publishes results to the repository's code scanning alerts,
2. on pull requests, posts a review with inline comments and one-click `suggestion` upgrades on the changed manifest lines,
3. keeps the report and SBOMs as a run artifact,
4. uploads the report to SecGuard when the `SECGUARD_URL` repository variable is set. For the hosted production deployment, set it to `https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net`; use your own base URL for a different deployment. Registered repositories authenticate with GitHub Actions OIDC (no repository token secret is required); a scoped `SECGUARD_API_TOKEN` may also be supplied. Dashboard uploads are restricted to trusted runs on `main`, not pull-request builds.

### Objectives and pull-request gates

Objectives are targets every application should meet: at most N critical or high findings, a minimum maintainability rating in stars, and a minimum health score. Signed-in GitHub users can set them under **My Applications > Objectives** (`PUT /api/objectives`); the table shows whether each application meets them.

On pull requests the action also scans the base commit and runs `python -m backend.repository gate`, which fails the check when the change

- adds findings at or above `gate-new-severity` (default `high`; findings are matched by rule, file and title, so moved lines do not count as new),
- lowers the maintainability rating by more than `gate-max-rating-drop` stars (default `0.2`), or
- misses an objective the base commit met (`objective-max-critical`, default `0`; `objective-max-high`, `objective-min-maintainability`, `objective-min-health`, off when empty).

The optional `gate-fail-on-license-violations: true` action input also fails the gate when the change introduces a new deny outcome from the configured licence policy. It is off by default; review-required dependencies remain visible without failing the gate. The equivalent CLI switch is `--fail-on-license-violations`, or set `SECGUARD_FAIL_ON_LICENSE_VIOLATIONS=true`.

Problems that already exist on the base branch never fail a pull request. Set `gate: false` to switch the gate off. The gate needs the base commit, so check out with `fetch-depth: 0`. Results are written to the job summary.

### Alerts, weekly digest and PDF reports

SecGuard supports subscriptions for new critical/high findings, trusted main-branch scan failures, objective regressions, overdue objectives, portfolio digests and scheduled retention failures. Retention alerts contain aggregate failed-deletion counts and safe error types only; they never include application identifiers or source paths. Workspace administrators choose event types, configured channels and daily/weekly/off digest frequency in **Settings > Alerts and digest**. New findings are compared with the previous scan, so moved lines are not new. Configure provider credentials in the server environment; webhook URLs and SMTP passwords are never shown in the UI.

The delivery queue deduplicates repeated events, retries failed deliveries with bounded backoff and exposes recent delivery status in Settings. Run `python -m backend.notifications worker` every five minutes on the server, or install `integrations/github/secguard-notifications-worker.yml` with repository secrets `SECGUARD_URL` and `SECGUARD_API_TOKEN`. See the [notification operations guide](docs/notifications.md) for event behaviour, channel capabilities, subscriptions, retries and secure setup.

| Variable | Purpose |
| --- | --- |
| `SECGUARD_SLACK_WEBHOOK_URL` | Slack incoming-webhook URL (https only) |
| `SECGUARD_TEAMS_WEBHOOK_URL` | Microsoft Teams Workflows webhook URL; receives an Adaptive Card (https only) |
| `SECGUARD_SMTP_HOST`, `SECGUARD_SMTP_PORT` (587), `SECGUARD_SMTP_USERNAME`, `SECGUARD_SMTP_PASSWORD`, `SECGUARD_SMTP_FROM` | Email delivery; STARTTLS on 587, implicit TLS on 465 |
| `SECGUARD_ALERT_EMAILS` | Comma-separated recipients |
| `SECGUARD_PUBLIC_URL` | Base URL of this server, used for links in alerts and digests |

The Settings page also provides test delivery, an immediate manual digest and a recent delivery history. The digest lists application health, maintainability, open critical/high findings, objective status and findings added in the selected daily or weekly window.

Alerts and the digest cover every GitHub-connected application on the server regardless of who can read its repository, so send them only to channels and addresses whose members may see the whole portfolio.

PDF management reports: **PDF report** on an application's health page (`GET /api/applications/<id>/report.pdf`) and **Portfolio PDF** on My Applications (`GET /api/reports/portfolio.pdf`, limited to the applications the signed-in user can read).

### Ticket sync

Findings can become GitHub issues, Jira issues or Azure DevOps work items, and their status stays in sync both ways. Choose one tracker with `SECGUARD_TICKET_PROVIDER` (`github`, `jira` or `azure`); its tokens live in the server environment and are never sent to the browser. Jira and Azure DevOps URLs must use `https://`.

| Variable | Purpose |
| --- | --- |
| `SECGUARD_TICKET_MIN_SEVERITY` | Severity (default `high`) at or above which each scan opens a ticket for every active finding without one; `none` opens tickets only from the finding page |
| `SECGUARD_GITHUB_TICKET_TOKEN` | GitHub token with *Issues: read and write* on the applications' repositories; issues open in each application's own repository |
| `SECGUARD_TICKET_WEBHOOK_SECRET` | Secret of a GitHub *Issues* webhook pointing at `/api/tickets/github/webhook`, so issue changes arrive instantly |
| `SECGUARD_JIRA_URL`, `SECGUARD_JIRA_EMAIL`, `SECGUARD_JIRA_API_TOKEN`, `SECGUARD_JIRA_PROJECT`, `SECGUARD_JIRA_ISSUE_TYPE` (Bug) | Jira Cloud; `SECGUARD_JIRA_WONT_FIX_RESOLUTION` (Won't Do) is set on not-planned closures when the transition screen has a Resolution field, and a transition named like Reject, Decline or Won't Do is preferred |
| `SECGUARD_AZURE_DEVOPS_URL`, `SECGUARD_AZURE_DEVOPS_PROJECT`, `SECGUARD_AZURE_DEVOPS_TOKEN`, `SECGUARD_AZURE_DEVOPS_WORK_ITEM_TYPE` (Bug) | Azure DevOps Boards; `SECGUARD_AZURE_DEVOPS_OPEN_STATE` (Active), `_DONE_STATE` (Closed) and `_WONT_FIX_STATE` (Removed) match your process |

How status flows:

- Marking a finding as a false positive or an accepted risk closes its ticket as not planned (Jira: a transition to a Done status; Azure DevOps: the won't-fix state); setting it back to Open or In progress reopens it.
- Closing a ticket as not planned (GitHub "not planned", Jira resolutions such as Won't Do, Azure DevOps won't-fix state) marks the finding as an accepted risk, and reopening the ticket reopens the finding. The change appears in the finding's history under the ticket's name, for example `GitHub issue acme/api#12`.
- A ticket closed as done leaves the finding open until a scan confirms the fix: when the newest scan no longer detects the finding SecGuard closes the ticket, and when it still detects a finding whose ticket was closed, SecGuard reopens the ticket.

Every scan (GitHub upload, URL scan or Mendix/OutSystems model) syncs in the background, and ticket updates that failed earlier are retried. **Sync now** on a finding (`POST /api/applications/<id>/tickets/sync`) and **Settings > Ticket sync > Sync all applications now** (`POST /api/tickets/sync`, administrators) read Jira and Azure DevOps changes between scans. Opening and syncing tickets needs the same write access as changing a finding's status; read-only team members cannot.

### Teams and business units

Signed-in GitHub users define teams under **Settings > Teams and business units** (`PUT /api/teams`): a name, an optional business unit, the applications the team owns and its GitHub members. **My Applications** then shows a rollup per team and business unit, a filter for both, the team next to each application, and a **Portfolio PDF** for the selected team or business unit (`GET /api/reports/portfolio.pdf?team=<team id>` or `?unit=<business unit>`).

Team members can read the team's applications even without access to the GitHub repository. That access is read-only: running a scan, renaming and changing finding status still need write access on GitHub. Only administrators see team members.

### Phase 4 platform details

- [Mendix project detection, MxBuild and GitHub Action](docs/platforms/mendix-phase4.md)
- [OutSystems export contract, diagnostics and LifeTime feasibility](docs/platforms/outsystems-phase4.md)
- [Low-code model health dimensions, scoring and comparability](docs/platforms/low-code-health.md)

### Mendix applications on GitHub

For every Mendix project (`*.mpr`, outside `node_modules`, `deployment`, `releases` and `.mendix-cache`; list them with `python -m backend.repository mendix-projects`), the action downloads the matching MxBuild from `https://cdn.mendix.com/runtime/mxbuild-<version>.tar.gz`, exports the model with `mx dump-mpr` (Mendix Studio Pro 10.0.0 and later) and runs the Mendix security rules on it. Projects below Mendix Studio Pro 10.0.0 are reported as *Not analysed* without downloading MxBuild. For supported 10.x and later versions, an unavailable matching MxBuild distribution or failed export is reported explicitly and never treated as a clean model scan. Findings on the platform's own `System` module are left out, because it can't be changed in the app. The findings (`MXSEC-*`) are part of the application's report, located at their `.mpr` file, and count towards its security health. A project whose export fails is shown as *Not analysed* with the reason on the Application Health page, instead of looking clean. The version is read from each `.mpr`; set the `mendix-version:` input if that fails, or `mendix: false` to skip the export. Locally, pass `--mendix-model` an export file (single project) or a directory holding `<project path>.json`, e.g. `exports/billing/Billing.mpr.json`.

### Sign in with GitHub

With GitHub sign-in configured, SecGuard automatically redirects signed-out visitors to GitHub; if they already have a GitHub session and have approved SecGuard, they return without another sign-in step. Otherwise GitHub prompts them to sign in or approve access. After GitHub confirms the account, the user returns to the page they asked for, and the top bar shows their GitHub account on every page. **My Applications** lists the GitHub repositories you explicitly register by URL (plus read-only applications granted through team membership), under their application names, like Sigrid systems, each with its latest scan and health grade; selecting one opens its **Application Health** page (vulnerable dependencies with the minimum fixing version, licences, freshness, code quality, SBOM downloads). Scans of repositories the user cannot read are hidden from every application, findings, SBOM and portfolio endpoint. **Run scan** starts the repository's SecGuard workflow and needs write access.

Each application has its own name, as in Sigrid, independent of the GitHub repository it is attached to. Set it in the workflow with `application-name:` (or the `SECGUARD_APPLICATION_NAME` repository variable used by the bundled workflow), or with **Rename** on the Application Health page (`PUT /api/repositories/<owner>/<repo>/name`, needs write access). A name set in SecGuard wins over the workflow's; without either, the repository name without its owner is used.

1. Create an OAuth app (GitHub > Settings > Developer settings > OAuth Apps) with the callback URL `https://<your-secguard-host>/auth/github/callback`.
2. Set:

| Variable | Purpose |
| --- | --- |
| `SECGUARD_GITHUB_CLIENT_ID` / `SECGUARD_GITHUB_CLIENT_SECRET` | OAuth app credentials. Sign-in, and repository filtering, are off while either is empty. |
| `SECGUARD_SECRET_KEY` | Signs the session cookie. When unset, the key is derived from the OAuth client secret so cookies survive restarts; without either, users are signed out on every restart. |
| `SECGUARD_SECURE_COOKIES` | `1` when served over HTTPS. |
| `SECGUARD_GITHUB_CALLBACK_URL` | Optional; the exact callback URL registered on the OAuth app when it cannot be derived from the request. |
| `SECGUARD_PROXY_DEPTH` | Number of proxies in front of SecGuard; their `X-Forwarded-*` headers then decide the public scheme and host used for the OAuth callback (default 0). |
| `SECGUARD_TRUST_FIRST_FORWARDED_VALUE` | `1` when the number of proxies is unknown (Azure Front Door in front of App Service, for example): the first `X-Forwarded-Proto`/`X-Forwarded-Host` value decides the public address instead. |
| `SECGUARD_GITHUB_WORKFLOW` | Workflow file **Run scan** starts (default `secguard.yml`). |
| `SECGUARD_SESSION_HOURS` | Session lifetime (default 8). |

The login uses the authorization-code flow with `state` and PKCE; the pending handshake and the signed-in sessions live in the shared store (Postgres when configured, JSON files under `data/sessions/` otherwise) so a restart or a second worker cannot strand a sign-in, and the cookie only carries a random session id.

GitHub answers "The redirect_uri is not associated with this application" when the callback SecGuard sends differs from the one registered on the OAuth app. SecGuard always sends `<public-address>/auth/github/callback`; behind a proxy, set `SECGUARD_PROXY_DEPTH` so the public address comes from the proxy's `X-Forwarded-*` headers, or set `SECGUARD_GITHUB_CALLBACK_URL` to the registered URL.

## API reference

The [OpenAPI 3.1 specification](openapi.yaml) documents the supported HTTP API, including authentication, request methods, parameters and response contracts. CI compares the specification with Flask's registered `/api/*` and `/auth/*` routes and fails when a route or method is undocumented.

## API keys

Besides the single `SECGUARD_API_TOKEN`, administrators can issue keys for each person or service. Each key has scopes and an expiry date.

| Scope | Allows |
| --- | --- |
| `scan` | Starting web and model scans and uploading repository scans (`/api/discover`, `/api/mendix/analyze`, `/api/outsystems/analyze`, `/api/repository/scans`) |
| `admin` | Everything `scan` allows, plus deleting applications, retention, objectives, teams, the audit log and managing keys |

```bash
curl -X POST -H "Authorization: Bearer $SECGUARD_API_TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "ci-uploader", "scopes": ["scan"], "expires_in_days": 90}' https://<host>/api/keys
```

The response contains the token (`sgk_<id>_<secret>`). It is shown only once; SecGuard stores a salted PBKDF2-HMAC-SHA256 verifier, not the token. Send it the same way as the master token: `Authorization: Bearer` or `X-API-Key`. Keys last from 1 to 365 days (default 90). `GET /api/keys` lists keys without their secrets, and `DELETE /api/keys/<id>` revokes one immediately. To rotate a key, create the replacement, switch the caller over, then revoke the old one. The audit log records a key's requests as `api-key:<id>`. Keys using the previous SHA-256-only verifier must be recreated.

## Security configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECGUARD_PRODUCTION` | off | Refuse to start when sign-in, the session key, secure cookies, the API token or Postgres is missing, or private targets are allowed. |
| `SECGUARD_ALLOW_FILE_STORAGE` | off | With `SECGUARD_PRODUCTION`, accept JSON-file storage instead of Postgres (only on a persistent volume). |
| `SECGUARD_API_TOKEN` | empty | Shared secret for the scanning and delete endpoints, sent as `Authorization: Bearer <token>` or `X-API-Key`. When it is empty those endpoints only answer direct requests from the loopback interface — requests carrying `X-Forwarded-For`, `X-Real-IP` or `Forwarded` are refused, so a reverse proxy cannot make remote callers look local. Configure a token when serving SecGuard behind a proxy. Set it in the UI's *API token* field. |
| `SECGUARD_ALLOW_PRIVATE_TARGETS` | `0` | Allow scanning targets that resolve to loopback, RFC1918, link-local or reserved addresses. Off by default, so the scanner cannot be pointed at internal services or cloud metadata endpoints. |
| `SECGUARD_ALLOWED_TARGET_HOSTS` | empty | Comma-separated hostnames that may be scanned regardless of the address they resolve to, e.g. `127.0.0.1,localhost` for a local test target. |
| `SECGUARD_ADMINS` | empty | Reserved for future user-role administration; it does not currently restrict application access. |
| `SECGUARD_RATE_LIMIT_REQUESTS` | `10` | Scan requests allowed per client address per window. |
| `SECGUARD_RATE_LIMIT_WINDOW` | `60` | Rate-limit window in seconds. |
| `POSTGRES_URL` / `DATABASE_URL` | empty | Postgres connection string (e.g. from Neon) that moves storage from JSON files to the database. See **Database**. |

Target policy is enforced before the first request, again on every redirect hop, and once more against the address each connection actually lands on, so neither a redirect nor a second DNS answer can steer the scanner onto an internal address. Scans always run over direct connections: proxy settings are ignored and an explicitly proxied request is refused, because a proxy would connect on the scanner's behalf. Other environment settings, such as `REQUESTS_CA_BUNDLE`, still apply. The rate limiter uses the shared Postgres budget when Postgres is configured; its in-process fallback is for local single-worker development only.

With Postgres configured, rate-limit budgets are shared atomically across workers and instances. The in-process limiter is for local single-worker development only; deployed rate-limited endpoints fail closed when the shared Postgres limiter is unavailable.

Only scan applications you are authorised to test. The scanner is passive apart from unauthenticated GET requests to common paths; it does not attempt exploitation.

Existing `secguard.yml` files are preserved rather than replaced. New installations default to the hosted production endpoint. Existing installations created before this default should refresh their registered workflow or manually update the `uses` pin to `FABRICADO08/secguard@052110c15f8c5142eb75764e04d25aabf4644981` and set `server-url` to `${{ vars.SECGUARD_URL || 'https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net' }}`. Setting the `SECGUARD_URL` Actions variable to the same hosted URL also works with the older workflow template. If an existing workflow does not include the OIDC upload permission and main-branch checkout used by SecGuard, the Applications page reports the missing capabilities and does not claim that the first scan has been queued. Update that workflow before relying on scheduled or manual dashboard uploads.

## User roles (paused)

User-role enforcement is currently disabled. Every signed-in GitHub user can view the shared application portfolio and use the shared SecGuard workflows, regardless of any previously stored `SEC_Administrator` or `SEC_User` assignment. The `/access-control.html` page redirects to **My Applications**, and the legacy `/api/admin/access-control` endpoint returns 404 while role management is paused.

GitHub permissions still apply independently: users can only register, manually scan, or rename repositories for which their GitHub account has the required repository and workflow permissions. Anonymous visitors do not receive the shared application portfolio. Deployment-level API-key management and audit access continue to require deployment credentials; user-role assignments do not grant those privileges.

Existing role and application-assignment records are retained but ignored. They can be reactivated in a future release after the role model and administration workflow are revisited.


Security operations: [API route security review](docs/security/api-route-review.md), [generated workflow action pinning](docs/security/workflow-action-pinning.md), [rate-limit policy](docs/security/rate-limit-policy.md), [audit event coverage matrix](docs/security/audit-event-matrix.md), [secrets management](docs/security/secrets-management.md), [threat model](docs/security/threat-model.md).


Privacy and recovery: [data inventory and baseline retention](docs/privacy/data-inventory-and-retention.md), [operations runbook](docs/operations.md).

Phase 5: [durable PostgreSQL job queue foundation](docs/operations/durable-job-queue.md), [observability and scan metrics](docs/operations/observability.md), [scan performance baseline and durable queue gates](docs/operations/scan-performance-baseline.md), [advisory cache operations](docs/operations/advisory-cache.md), [evidence package export](docs/privacy/evidence-package-export.md), [UI accessibility review](docs/ui/accessibility-review.md), [Portfolio and System Summary navigation model](docs/ui/phase5-navigation-model.md).


### Licence compliance policies

SecGuard supports allow, deny and review-required rules at portfolio, system, repository and package scope. Manage shared portfolio/system policies with `GET/PUT /api/portfolio/license-policy`; repository-specific rules live in `.secguard/license-policy.json`. Time-bound exceptions require an owner, rationale and expiry and are retained in the policy change history. See [licence compliance policy documentation](docs/security/license-compliance.md) for the schema, SPDX expression handling and CI gate configuration.

New Scan upload guide: [docs/ui/new-scan-upload.md](docs/ui/new-scan-upload.md).


Organisation tenancy architecture: [docs/security/multi-tenancy-architecture.md](docs/security/multi-tenancy-architecture.md) — proposed design only.


Enterprise authentication and GitHub App design: [docs/security/enterprise-authentication.md](docs/security/enterprise-authentication.md) — proposed design only.

The Portfolio dashboard is the single portfolio overview; [Manage systems](frontend/manage-systems.html) remains the operational administration view for system registration, team assignments and governed objectives.

- [Data inventory and retention policy](docs/compliance/data-retention.md) — current controls and outstanding Phase 5 gaps.

- [System Summary navigation and accessibility](docs/ui/system-summary-navigation.md) — domain routes, keyboard behaviour and contrast checks.


## Recent workflow compatibility fix

- The bundled manual **Run scan** workflow now grants GitHub OIDC upload permission at workflow and job scope, checks out the repository default branch for manual/scheduled runs (while preserving PR and deployment commit scans), and invokes the validated SecGuard action by immutable commit pin `052110c15f8c5142eb75764e04d25aabf4644981`. This prevents existing installs from being reported as missing the upload endpoint/action.

## Recent Phase 5 UI work

- The Portfolio is the single portfolio overview; Manage systems remains focused on administration. System Summary provides direct links to Summary, Security, Maintainability, Architecture and Open source. The OutSystems upload flow validates JSON before submission and announces progress/results. Browser smoke coverage includes 360px layouts and the Manage systems scanned-count regression.
- System Summary domain links preserve the selected application in each URL, expose the current domain and support keyboard navigation at 360px; see [System Summary navigation and accessibility](docs/ui/system-summary-navigation.md).
- Findings and Manage systems now paginate large tables (25/50/100 rows), announce the visible range, and support keyboard-operable page navigation. Findings CSV export retains the full filtered result set. Automated browser coverage checks responsive widths from 360px to 1440px; the manual accessibility matrix remains outstanding. See [UI accessibility review](docs/ui/accessibility-review.md).
- The shared browser route matrix now checks 360px mobile, 768px tablet, 1024px laptop and 1440px desktop layouts; the large Findings table additionally checks 390px.

CI self-scan failures upload a short-lived `secguard-self-scan-report` artifact with coverage and exclusion diagnostics to help investigate parser fixture leakage.

- Shared shell accessibility now names scrollable table regions and data tables, scopes column headers, and announces notices consistently; automated checks cover these semantics and failed-load alerts.

- CI stale-run cleanup is now scoped to the current PR branch, bounded to ten cancellations and capped at two minutes; workflow concurrency remains the primary superseded-run cancellation mechanism.

- Browser accessibility checks now audit visible form-control names and chart image names across the primary route set; the deployment authorization smoke check retries transient production HTTP timeouts rather than weakening authorization expectations.

- The shared navigation uses a high-contrast navy enterprise treatment with explicit hover/active states; horizontally scrollable tables receive a visible keyboard-focus outline.
