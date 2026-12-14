# SecGuard threat model

**Status:** Initial reviewed baseline  
**Last reviewed:** 2026-12-03  
**Scope:** SecGuard application, repository scanner, model parsers, integrations and CI/CD.

This is a living engineering threat model, not a certification or a guarantee that all risks are eliminated. Revisit it when a new scanner, integration, storage backend, authentication flow or deployment boundary is introduced.

## Assets to protect

| Asset | Why it matters |
| --- | --- |
| GitHub OAuth client secret, session signing key, API tokens, API keys and webhook credentials | Can grant access to scan, read, modify or delete customer data |
| Postgres connection string and stored records | Holds application inventory, findings, triage, sessions and audit events |
| Repository source and model exports | May contain proprietary code, secrets and sensitive business logic |
| Findings, evidence, reports and SBOMs | Can disclose exploitable weaknesses, package inventory and internal architecture |
| GitHub OIDC tokens and Azure federated deployment identity | Can authorize report uploads or production deployment |
| Audit records and request logs | Provide operational accountability and incident evidence |
| Scanner availability and outbound network capacity | Scans can fan out into many network requests and consume worker resources |

## Trust boundaries

1. **Internet to URL scanner:** Submitted URLs, redirects, DNS answers, HTTP responses, pages, scripts and TLS endpoints are untrusted.
2. **Upload boundary:** Mendix/OutSystems model exports and repository scan reports are attacker-controlled input until size, shape and schema validation succeeds.
3. **Repository boundary:** Checked-out source, manifests, workflow files and git history are untrusted data. The scanner should parse them, not execute repository build scripts.
4. **GitHub identity boundary:** OAuth identities, API keys and GitHub Actions OIDC claims must be verified before protected operations.
5. **Application to database:** Database credentials and stored records are privileged; production uses TLS-enabled Postgres and shared counters.
6. **CI/CD to Azure:** Workflow permissions and federated identity determine which code can publish an artifact or deploy the production app.
7. **Third-party dependency boundary:** Python packages, GitHub Actions and advisory/registry responses are external supply-chain inputs.

## Threat scenarios and controls

| Threat | Impact | Current controls | Residual risk / follow-up |
| --- | --- | --- | --- |
| SSRF through submitted URL, redirect or DNS rebinding | Access to internal services or cloud metadata | URL validation, address checks, redirect validation, private-target opt-in and host allow-list | Network egress restrictions at the hosting layer are still recommended; test new URL/redirect paths |
| Malicious or oversized model export | Parser crash, resource exhaustion or unsafe interpretation | Upload size limit, structured parsing, controlled validation errors and parser fixtures | Continue fuzzing malformed/nested inputs and keep upload limits conservative |
| Malicious repository content | Arbitrary code execution in the scanner runner | Repository scanner reads manifests/source/configuration; CI uses isolated GitHub-hosted runners and does not run the target repository's build scripts | Keep new ecosystem integrations data-only; review any feature that invokes package managers or build tools |
| Forged GitHub OIDC upload | Unauthorized report ingestion | Signature verification, RS256, issuer/audience/required-claim checks, trusted repository/workflow policy and branch/event restrictions | Review trusted repositories and workflow paths when adding installations; keep token permissions minimal |
| Stolen API token or OAuth secret | Unauthorized scan, data access or deletion | Production startup checks, secret storage guidance, secure session cookies, scoped API keys, shared rate limits and secret scanning | Rotate immediately on suspicion; add stronger managed-secret integration and finer roles in later phases |
| Cross-worker rate-limit bypass | Excessive scan fan-out | Atomic Postgres counters shared by workers; production fails closed with HTTP 503 when unavailable | Monitor Postgres health and rate-limit backend errors |
| Database compromise or backup exposure | Disclosure or tampering of stored findings and sessions | TLS-enabled Postgres, production Postgres requirement, append-only audit trigger and documented backup controls | Database access policy, encryption/key ownership and backup retention remain operator responsibilities |
| CI workflow/action compromise | Secret theft or malicious production deployment | Explicit least-privilege job permissions, SHA-pinned third-party actions (including composite-action dependencies), Azure OIDC login, CodeQL and Gitleaks CI | Review every action SHA update; keep deployment identity scoped to the target app |
| Dependency compromise or known vulnerable package | Scanner compromise or exploitable runtime | Exact-pinned direct dependencies, Dependabot, CodeQL, SBOM artifact and weekly triage | Add lock hashes and automated vulnerability policy gates as a follow-up |
| Secret committed to source or history | Credential misuse and data exposure | Gitleaks full-history scan, SecGuard secret-history rule, documented rotation/revocation process | A detected secret must be revoked first; removing it from the latest tree is not sufficient |
| Audit evidence modified or deleted | Loss of accountability | Postgres append-only trigger and documented export/retention process | File-backed audit logs and privileged database operations require external controls and monitoring |
| Scan flood or expensive target | Service degradation and unexpected outbound traffic | Shared request rate limiting, bounded crawler/probe settings and worker timeouts | Add queue-based admission control and per-tenant budgets in the scale phase |

## Security invariants

- Production mode must fail startup when required authentication, session, API-token or database settings are missing.
- Public deployments must not enable private-target scanning by default.
- Production rate-limited endpoints must not silently downgrade to process-local counters.
- A repository report upload must be authenticated and schema-validated before persistence.
- GitHub OIDC trust is based on verified claims and an explicit repository/workflow policy, not a caller-supplied repository name alone.
- Secrets must never be committed, returned in findings, included in logs or embedded in frontend assets.
- Third-party workflow actions must be pinned to immutable commit SHAs.
- Database migrations are additive; backups and restore procedures must be rehearsed before risky schema releases.

## Review checklist

Review this model for every material change to URL fetching, parser formats, repository checkout, OIDC, authentication, storage, audit logging, deployment workflows or external integrations. Record the change, new abuse cases, control owner and residual risk in the pull request.
