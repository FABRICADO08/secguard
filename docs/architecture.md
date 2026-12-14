# SecGuard architecture

## Runtime boundaries

SecGuard is a Flask application with a static frontend. The entry point in `backend/app.py` configures production validation, request logging, proxy handling, security headers and route registration. Route modules keep HTTP concerns separate from discovery, platform analysis, repository scanning and persistence.

~~~mermaid
flowchart TD
    UI[Static web UI] --> HTTP[Flask application and middleware]
    CLI[Repository scanner CLI] --> Repo[Repository analysis pipeline]
    GHA[Installed GitHub Action] --> Repo
    HTTP --> Auth[GitHub OAuth, API tokens, scoped keys and OIDC]
    HTTP --> URL[URL discovery routes]
    HTTP --> Model[Mendix and OutSystems model routes]
    HTTP --> Ingest[Repository report ingestion]
    URL --> Discover[Fingerprint, crawl, endpoints, scripts, TLS and configuration probes]
    Discover --> Rules[Generic rule engine]
    Model --> Parsers[Platform parsers and security analyzers]
    Parsers --> Findings[Normalized findings and risk scoring]
    Rules --> Findings
    Repo --> Findings
    Ingest --> Findings
    Findings --> Store[Storage adapters]
    Store --> PG[(Postgres)]
    Store --> Files[(JSON files for local or explicit file storage)]
    Findings --> Portfolio[Portfolio, reports, objectives and alerts]
    Portfolio --> UI
    HTTP --> Audit[Audit middleware and append-only audit store]
    Audit --> PG
    Audit --> Files
~~~

## Scan lifecycles

### URL / web application scan

1. The discovery route validates the submitted HTTP(S) URL and applies the target/SSRF allow-list.
2. Fingerprinting fetches the application and identifies technologies.
3. Discovery gathers pages, links, forms, endpoints, robots/sitemaps, scripts, libraries, reflection signals, common API paths, exposed configuration paths and TLS information.
4. The generic rule engine evaluates the resulting `ScanContext`. Individual rule failures are retained as rule errors rather than silently being presented as successful checks.
5. Findings are normalized, scored and converted into prioritised recommendations.
6. The application and findings are persisted; ticket and alert integrations are invoked when configured.

### Mendix and OutSystems model analysis

The model routes validate JSON or multipart uploads, enforce the model upload limit, parse the platform export and run platform-specific security analyzers. Findings are normalized into the same finding shape used by URL and repository scans. Platform-specific rule metadata is published through `GET /api/rules`.

### Repository analysis

The CLI and installed GitHub Action run the same repository scanner. It discovers dependency manifests and lockfiles, queries advisory/registry sources when network access is enabled, analyses dependency reachability, licences, package supply-chain signals, source-code security, git-history secrets, infrastructure configuration and maintainability. It can emit CycloneDX, SPDX and SARIF outputs. The report upload route validates the report schema, authenticates the caller (scoped API key, configured API token or trusted GitHub Actions OIDC), stores the application and findings, and triggers configured integrations.

The required CI self-scan uses the offline mode so it does not depend on registry or advisory service availability.

## Component map

| Area | Responsibility |
| --- | --- |
| `backend/app.py` | Application setup, production checks, middleware and route registration |
| `backend/route_*.py` | HTTP endpoints and request/response contracts |
| `backend/discovery/` | URL validation, fingerprinting, crawling, endpoint and TLS discovery |
| `backend/rules/` | Generic web rule definitions, context and rule engine |
| `backend/platforms/mendix/` | Mendix export parsing, normalized model and security analysis |
| `backend/platforms/outsystems/` | OutSystems export parsing and security analysis |
| `backend/repository/` | CLI, manifests, advisories, reachability, code/IaC security, SBOM and SARIF |
| `backend/risk/` and `backend/recommendations.py` | Finding confidence, risk summaries and remediation guidance |
| `backend/storage/` | File/Postgres adapters, migrations, audit, retention and sessions |
| `backend/security/` | GitHub OAuth, API keys, OIDC verification, rate limiting and target policy |
| `frontend/` | Static application pages and browser-side interactions |

## Persistence and deployment model

The storage modules expose a common interface. With `POSTGRES_URL` or `DATABASE_URL`, records are stored in Postgres; otherwise local development uses JSON files under `data/`. Postgres stores JSONB application/finding documents and relational tables for names, triage, sessions, audit and shared rate-limit counters. Schema changes are append-only numbered migrations in `backend/storage/db.py`; migrations execute transactionally under a Postgres advisory lock.

Production should use Postgres. The process-local rate limiter is only a development fallback; production requires the shared Postgres counter and returns HTTP 503 for rate-limited endpoints if that backend is unavailable. App Service local disk is not a durable multi-instance store.

See [deployment](deployment.md) for the hosting sequence and required configuration, and [operations](operations.md) for backup, restore, retention and deletion procedures.
