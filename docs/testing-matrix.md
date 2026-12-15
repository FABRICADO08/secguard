# SecGuard test and coverage matrix

The versioned [application scan coverage matrix](scan-coverage-matrix.md) is the top-level input/analyzer/limitation contract. This document maps the current deterministic test suite to the production-critical parts of SecGuard. CI runs the complete suite on every pull request and push to `main`; it also runs the offline repository self-scan. Backend branch coverage is printed in CI so uncovered branches can be prioritised from measured evidence rather than guessed.

## Analysis and platform coverage

| Subsystem | Test coverage | Key cases exercised |
| --- | --- | --- |
| URL discovery and fingerprinting | `test_api_discovery.py`, `test_deep_discovery.py`, `test_fingerprint.py`, `test_tls.py` | Discovery stages, redirects and target errors, endpoint discovery, TLS protocol/certificate behaviour |
| Generic rule packs | `test_generic_rules.py`, `test_generic_rules_extended.py`, `test_security.py`, `test_dependency_scanning.py`, `test_code_security.py`, `test_configuration_scanner.py` | Rule evidence, severity/confidence, dependency disclosures, shared-cache session responses, code injection/deserialization/transport, exposed configuration paths |
| Mendix model analysis | `test_mendix_analysis_api.py`, `test_mendix_real_export.py`, `test_mendix_risk.py`, `test_repository_mendix.py` | JSON and multipart uploads, malformed and non-object input, real-export fixture, findings normalisation and repository integration |
| OutSystems model analysis | `test_outsystems_analysis_api.py`, `test_outsystems_parser.py` | Camel/Pascal case input, roles, REST methods, site properties, entity exposure, malformed/partial uploads and normalized findings |
| Hybrid applications and target orchestration | `test_hybrid_targets.py`, `tests/e2e/browser-smoke.spec.js` | Legacy target hydration without changing parent IDs, durable empty-target state, child scan provenance, repository workflow upload linkage, one/all target partial failures, URL scheduling, target label/schedule editing, pause/resume/removal, model JSON validation and correlation without deduplication |
| Low-code health and reporting | `test_low_code_health.py`, `test_reports.py`, `tests/e2e/browser-smoke.spec.js` | Mendix/OutSystems score dimensions, rule/source evidence, score penalties/clamping and grades, unsupported/partial evidence, comparability, per-project unavailable states and PDF remediation verification |
| Mendix Action export execution | `test_mxbuild_execution.py`, `test_mendix_mxbuild.py`, `test_security_workflows.py` | Bounded streaming export, success/non-zero/timeout/missing-tool paths, diagnostic-tail memory bounds, PR head/base history-skip policy and validation-run concurrency |
| Repository scanner and reachability | `test_repository_scanner.py`, `test_native_reachability.py`, `test_maintainability.py`, `test_repository_e2e.py` | Representative Python/Node/monorepo/offline/unsupported fixtures, per-ecosystem coverage, provenance, SARIF/SBOM outputs, Git-history partial states and report ingestion |
| Vulnerability and supply-chain analysis | `test_vulnerability_intelligence.py`, `test_repository_scanner.py`, `test_repository_ecosystems.py`, `test_repository_manifests.py`, `test_repository_e2e.py` | Pinned offline OSV fixtures, registry and OSV transient retry behaviour, source provenance/freshness, batch/detail outages, alias de-duplication, supported/unsupported ranges, Maven and ecosystem version ranges, EOL provenance, typosquatting, release age, maintainers and licence verdicts |
| Secret and code security analysis | `test_code_security.py`, `test_repository_scanner.py` | Working-tree secrets, placeholders and test-path exclusions, removed secrets in git history, language-specific unsafe patterns and redaction |
| Infrastructure-as-code security | `test_infrastructure.py` | Docker/Containerfile, Kubernetes YAML, Terraform, Azure Bicep explicit public-access/legacy-TLS properties, GitHub Actions workflow permissions and injection, suppression, SARIF and report ingestion |
| SBOM and SARIF output | `test_repository_scanner.py` | CycloneDX 1.5, SPDX 2.3, package URLs, vulnerability output and SARIF rules/results |

## Repository language and package-manager fixtures

The following ecosystems have deterministic manifest/lockfile fixtures in `test_repository_manifests.py` and/or `test_repository_ecosystems.py`:

| Ecosystem / manager | Fixture coverage |
| --- | --- |
| Python / PyPI | requirements files, pyproject, Poetry, Pipenv |
| JavaScript / npm | package.json, package-lock and npm metadata |
| .NET / NuGet | csproj, central package versions and packages.config |
| Java / Maven and Gradle | pom.xml, Gradle scripts and version catalog |
| Go | go.mod |
| Rust / Cargo | Cargo.toml and Cargo.lock |
| PHP / Composer | composer.json and composer.lock |
| Ruby / Bundler | Gemfile and Gemfile.lock |
| Flutter / Dart pub | pubspec.yaml and pubspec.lock |
| Swift / Swift Package Manager and CocoaPods | Package.swift, Package.resolved, Podfile and Podfile.lock |

## Storage, identity and integration coverage

| Subsystem | Test coverage | Key cases exercised |
| --- | --- | --- |
| JSON/file storage | `test_app_api.py`, `test_finding_workflow.py`, `test_retention.py`, `test_audit_log.py` | File-backed application/finding persistence, retention, audit log writing and export |
| Postgres storage | `test_storage_db.py`, `test_shared_rate_limit.py` | Fake-connection storage contract, migrations, transactions, sessions, triage, shared counters and outage policy |
| Authentication and API keys | `test_security.py`, `test_access_control.py`, `test_api_keys.py`, `test_github_auth.py` | Loopback, API token, scoped keys, GitHub identity and allowed/denied access |
| GitHub OIDC and report upload | `test_github_oidc.py`, `test_repository_scanner.py` | Required claims, issuer/audience/algorithm, trusted repository/main workflow, denied tokens, report schema and upload path |
| Installed GitHub workflow | `test_github_workflow.py`, `test_github_auth.py` | Scheduled/manual triggers, OIDC permissions, main checkout, safe installation and existing workflow handling |
| GitHub required checks | `test_github_required_checks.py`, `test_github_auth.py` | Missing, pending, skipped, cancelled, scan-failed and policy-failed check diagnostics; PR workflow template, least-privilege permissions and commit-level API |
| Notification subscriptions and delivery | `test_notification_service.py`, `test_reports.py` | Workspace event/channel preferences, daily/weekly digest cadence, objective regression/overdue events, trusted OIDC scan-failure events, deduplication, bounded retries/dead-letter, delivery status and worker API |
| Health, logging and production configuration | `test_production_readiness.py`, `test_observability.py` | Startup validation, readiness, database outage, secret-safe logs and request IDs |
| API contracts and reporting | `test_app_api.py`, `test_reports.py`, `test_portfolio_summary.py`, `test_portfolio_open_source.py` | API response contracts, exports, portfolio rollups, per-system advisory-source status and open-source summaries |
| Remediation recommendations | `test_recommendations.py`, browser smoke tests | Action quality and unavailable reasons, severity/confidence/exposure/criticality/remediation priority, grouping and scope, compatible smallest fixes, supported effort/impact, HTTPS reference validation and rule-family verification |
| Health scoring and history | `test_health_scoring.py`, `test_repository_health_api.py`, `test_repository_scanner.py` | Versioned dimension formulas, score drivers, partial/unknown coverage, portfolio aggregation, persisted per-scan history and repository access checks |

## Scope boundaries and follow-up

- IaC coverage includes Docker/Containerfile, Kubernetes YAML, Terraform, GitHub Actions and Azure Bicep. Bicep checks currently flag explicit `allowBlobPublicAccess: true`, `publicNetworkAccess: 'Enabled'` and TLS 1.0/1.1 assignments. Parameterized or otherwise unresolved expressions are intentionally not inferred; they remain a coverage limitation rather than being treated as safe. See `tests/test_infrastructure.py` for positive, negative, suppression, SARIF and report-ingestion fixtures.
- Registry and advisory behaviour in required CI uses deterministic fixtures/mocks or the offline mode. The pinned OSV regression set lives in `tests/fixtures/osv/`; tests inject the batch and detail clients. CI does not require live registry credentials or live GitHub OAuth credentials. The scheduled Curated advisory intelligence freshness workflow runs the curated-source review-date checks quarterly.
- Coverage is reported, not yet enforced with a global percentage threshold. Establish and review the measured baseline before introducing a threshold, so the threshold cannot be set arbitrarily or hide untested high-risk paths.


The detailed repository package-manager declaration/lockfile matrix, parser boundaries and required fixture strategy are maintained in [Package ecosystem support](security/package-ecosystem-support.md). Keep that matrix aligned with parser behaviour in the same pull request.
