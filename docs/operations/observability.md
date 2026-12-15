# Production observability

## Current behaviour

SecGuard assigns a validated `X-Request-ID` to every HTTP request and returns it in the response. Structured request logs include method, route, status and duration; successful health checks are intentionally quiet. Production defaults to JSON logs on stderr, which Azure App Service can stream to Log Analytics.

When `APPLICATIONINSIGHTS_CONNECTION_STRING` is configured and the optional `azure-monitor-opentelemetry` package is installed, SecGuard configures the Azure Monitor OpenTelemetry exporter at startup. Without a connection string, local development and CI do not contact Azure. If the exporter package is absent, startup continues with a warning.

**Important limitation:** request access logs and Azure automatic request/dependency telemetry are not a substitute for scan/job business metrics. Scan outcome, scan-type duration, queue wait, backlog and worker retry metrics must be emitted by the scan/job lifecycle before dashboards or alerts can truthfully report them. Do not infer scan success from an HTTP 202 workflow-dispatch response.

## Implemented telemetry baseline

The shared Flask response hook emits OpenTelemetry API request counters and duration histograms when the OpenTelemetry API is installed and an exporter is configured. Dimensions use route templates, HTTP method and status class; raw URL paths, query strings, request bodies and application identifiers are not metric dimensions.

The same hook emits scan counters for URL discovery, Mendix, OutSystems, hybrid targets, repository report ingestion, repository workflow dispatch and trusted workflow failure notifications. Repository dispatch is recorded as `accepted`, never as a completed scan. Synchronous URL/model/hybrid requests emit scan-duration histograms. Repository reports now carry a bounded scanner-measured `scan.duration_ms`; the ingestion response exposes `scan_status`, `scan_duration_ms` and a generated `scan_id`, and metrics classify partial reports separately from completed reports. Response headers (`X-SecGuard-Scan-Outcome`, `X-SecGuard-Scan-Duration-Ms` and `X-SecGuard-Scan-ID`) carry bounded outcome/duration/correlation metadata to the telemetry hook without parsing or logging report bodies. The repository outcome uses the persisted application status, so incomplete Mendix exports cannot be counted as complete merely because the generic repository stage completed. Queue wait/backlog/retry metrics and external integration reliability metrics remain outstanding.

## Service indicators

| Indicator | Definition | Required dimensions |
| --- | --- | --- |
| API availability | Successful non-health API requests / all non-health API requests | route template, status class |
| API latency | Request duration distribution | route template |
| Scan success | Completed scans / terminal scans | scan type, outcome |
| Scan duration | Synchronous URL/model/hybrid request duration; repository scanner execution duration measured inside the repository scanner (does not yet include workflow queue time or upload latency) | scan type, outcome |
| Queue wait | Time from enqueue to worker start | job type |
| Queue backlog | Number of queued jobs | queue |
| Integration reliability | Successful external calls / completed external calls | integration, outcome |

Never use raw URLs, repository names, user identifiers, finding text, tokens, source code or request bodies as telemetry dimensions. Prefer bounded route templates and enumerated scan types/outcomes to avoid high-cardinality telemetry.

## Alert policy baseline

These are the documented starting thresholds and response owners, not claims that Azure Monitor alert resources are already provisioned. Tune them against a measured baseline. The deployment service register must name a primary and backup person for each owner role before paging is enabled; no individual on-call names are stored in this repository.

| Signal | Initial trigger | Owner role | Operator response |
| --- | --- | --- | --- |
| API 5xx rate | > 5% for 5 minutes with at least 20 requests | Platform operator (primary); SecGuard service owner (escalation) | Check App Service health, recent deployment, database readiness and dependency failures |
| API p95 latency | > 2 seconds for 10 minutes | Platform operator | Inspect slow route/dependency traces and database saturation |
| Scan failure rate | > 10% over 15 minutes with at least 10 terminal scans | SecGuard service owner (primary); scanner operator (response) | Compare failure classes by scan type; inspect scanner and integration health |
| Oldest queued job | > 5 minutes | Worker operator (once durable queue is deployed) | Check worker availability, queue connectivity and concurrency limits |
| Queue backlog | Continuously increasing for 10 minutes | Worker operator (once durable queue is deployed) | Apply backpressure, inspect worker throughput and target-level limits |
| Database readiness | readiness endpoint returns 503 for 2 minutes | Platform operator | Check Neon connectivity and connection limits; do not route traffic to an unready instance |

## Health semantics

- `GET /api/health` is a liveness check: it confirms that the web process responds.
- `GET /api/health/ready` is a readiness check: it returns 503 when the configured storage backend is unavailable.
- Neither endpoint should synchronously run deep external integration checks. Use separate, bounded diagnostics for GitHub, advisory providers and worker/queue dependencies.

## Correlation and privacy

Use the response `X-Request-ID` to find the corresponding request log. Background work must carry a generated job ID and originating request/correlation ID across enqueue, execution, retries and terminal state. The ticket-sync thread currently emits correlated start/terminal structured events and bounded job counters/duration; because it still runs in a daemon thread, it is not durable across process restarts and does not satisfy the durable queue requirement in Phase 5 issue #124. Log identifiers and bounded status codes only; never log credentials, authorization headers, webhook URLs, raw scanner evidence or full request payloads.

Background-job lifecycle events can be emitted through `record_background_job_event` with allow-listed job type/state plus validated opaque `job_id` and originating `X-Request-ID`; JSON logs keep these as separate correlation fields. Invalid correlation values are omitted. The durable worker integration must call this helper for enqueue, claim, heartbeat, retry and terminal transitions before queue correlation is considered complete.

The logging formatters redact common bearer credentials, API/access/refresh tokens, client secrets, passwords, URL user-info, direct email addresses and common contact/identity key-value fields before emitting plain-text or JSON log lines. Regression tests cover message text and exception stack traces. This is defence in depth, not permission to log secrets: new telemetry fields must remain allow-listed and must not contain request bodies, source code or raw scanner evidence.

Application Insights sampling and retention are controlled in Azure Monitor. Review ingestion volume and retention monthly, keep diagnostic access least-privileged, and validate redaction with automated tests before adding new telemetry fields.

## Rollout checklist

- [x] Add scan lifecycle counters and duration histograms for URL, model and repository scans; repository duration uses scanner-measured execution time, not upload request latency.
- [ ] Add queue enqueue/start/complete/fail/retry instrumentation and correlation propagation.
- [x] Verify telemetry dimensions and correlation logging use bounded route templates and generated scan IDs; full background-job redaction remains part of the queue rollout.
- [ ] Provision Azure Monitor dashboards and alert resources using the indicators above; add named primary/backup contacts and response links to the deployment service register.
- [x] Validate disabled, misconfigured and unavailable Application Insights behaviour in CI.
- [x] Document role-based alert owners, thresholds and response guidance; named individual contacts and Azure Monitor provisioning remain deployment tasks.
- [ ] Run a production-like scan and confirm its telemetry can be correlated end to end.


## Telemetry cardinality and privacy

Access logs and HTTP metric dimensions use Flask route templates (for example, `/api/repositories/<owner>/<name>/scan-status`) rather than raw URL paths. This avoids copying private repository names or application identifiers into telemetry and keeps metric cardinality bounded. Unmatched paths use the constant label `unmatched`. Query strings and request bodies are not included in access logs.
