# Flask API route security review

**Review date:** 2026-12-06  
**Scope:** Every registered `/api/*` and `/auth/*` Flask route, plus the shared request/authentication boundaries they depend on.  
**Status:** Static route review completed. Findings are tracked separately; this document does not claim those findings are already remediated.

## Review method and shared controls

The route map was cross-checked against `openapi.yaml`. CI now enforces exact coverage of every registered `/api/*` and `/auth/*` route and HTTP method through `tests/test_documentation.py`. The route inventory below records authentication, validation, SSRF/injection exposure, rate limiting and error handling for each path.

### Authentication and authorization boundaries

- Production startup requires GitHub OAuth, a session signing key, secure cookies, an API token and Postgres. Azure App Service Easy Auth protects the production application; only platform health probes and the privacy-register export path bypass Easy Auth.
- The privacy-register export remains protected by Flask `require_api_token`; bypassing Easy Auth is not bypassing application authentication.
- `require_scope(SCAN)` accepts a scoped scan/admin API key, the master API token, a trusted GitHub OIDC scan identity, or loopback-only local development access. `require_api_token` requires the admin scope/master token/allowed local development access.
- GitHub OAuth sessions are stored server-side. When OAuth is enabled, the shared `before_request` application-visibility check returns 404 for an application request from an anonymous user. Portfolio list routes return an empty list or 401 when signed out.
- Repository write operations additionally check the signed-in user's cached GitHub repository permissions. The GitHub API independently enforces write permission when workflow dispatch or repository changes are attempted.
- User-role enforcement is intentionally paused. Current policy allows any signed-in GitHub user to edit shared objectives and teams and to invoke some shared notification/ticket actions. This is documented as a residual product authorization policy, not treated as a bypass of the paused role system.

### SSRF, injection and storage controls

- URL discovery validates HTTP(S), rejects internal/reserved addresses by default, checks every redirect response and checks the peer address at connection time through the guarded transport adapter. Private-target scanning requires an explicit configuration override or host allowlist.
- The discovery session disables proxy selection so the scanner validates the actual destination connection rather than a proxy.
- Model uploads and repository report ingestion have explicit request-size limits and schema/root validation.
- Route modules do not build SQL statements from request strings. The Postgres storage layer uses bound parameters for user-derived IDs and values; no shell command is constructed from route input.
- GitHub and ticket-provider calls use configured endpoints and structured request parameters. GitHub workflow and fix-PR helpers translate provider errors into controlled API responses.
- Most route exceptions are logged server-side and return generic client errors. Discovery rejects user-info credentials and redacts sensitive query values from persisted/API-visible scan data and connection-error messages (fixed in PR #228).

### Rate limiting

The shared Postgres-backed limiter uses atomic upserts and fails closed in production if the shared store is unavailable. It applies per-user limits, plus repository/application resource limits where applicable, to discovery, model analysis, repository report ingestion, fix-PR creation, repository registration/refresh/dispatch, ticket sync/open, outbound notifications and the signed GitHub ticket webhook. Defaults are 10 requests per 60 seconds per route/user and an additional 10 per 60 seconds per repository/application. See [rate-limit policy](rate-limit-policy.md).

## Route-by-route checklist

| Route and method | Authentication / authorization | Input, SSRF and injection review | Rate limit | Disposition |
|---|---|---|---|---|
| `GET /api/health` | Public platform liveness probe | No user input; returns fixed service metadata | Not required | Reviewed; intentionally public |
| `GET /api/health/ready` | Public platform readiness probe | No user input; reports storage reachability only | Not required | Reviewed; intentionally public |
| `GET /api/auth/me` | Server-side GitHub session | No caller-controlled input; returns current session identity/status | Not required | Reviewed |
| `GET /auth/github/login` | Starts OAuth; no existing session required | `next` is constrained to known local landing pages; OAuth state and PKCE are generated | Not required | Reviewed |
| `GET /auth/github/callback` | OAuth state, code exchange and PKCE validation | Query values are validated as part of the OAuth handshake; provider errors are normalised | Not required | Reviewed |
| `POST /auth/logout` | Current session cookie | No caller-controlled payload; server-side session is revoked | Not required | Reviewed |
| `GET /api/applications` | OAuth visibility filter; anonymous users receive no portfolio | No user input; stored summaries are returned | Not required | Reviewed |
| `GET /api/portfolio/summary` | OAuth visibility filter | No user input; aggregates visible application records | Not required | Reviewed |
| `GET /api/portfolio/open-source` | OAuth visibility filter | No user input; aggregates stored scan inventory | Not required | Reviewed |
| `GET /api/applications/{application_id}` | Shared application visibility guard; anonymous requests are hidden as 404 | ID is a single route segment; storage uses parameterized database lookups | Not required | Reviewed; URL-secret exposure tracked in #222 |
| `DELETE /api/applications/{application_id}` | Admin API token / admin-scoped key | JSON object and idempotency key are validated; deletion service enforces legal holds and idempotency | Not separately rate-limited | Reviewed |
| `POST /api/retention/prune` | Admin API token / admin-scoped key | Only the documented dry-run query flag is consumed; retention policy is server-controlled | Not separately rate-limited | Reviewed |
| `GET /api/applications/{application_id}/findings` | Shared application visibility guard | Filter fields are selected from a fixed allowlist; comparisons are value-based | Not required | Reviewed |
| `GET /api/applications/{application_id}/findings/{finding_id}` | Shared application visibility guard | Finding lookup is scoped to the requested application | Not required | Reviewed |
| `PUT /api/applications/{application_id}/findings/{finding_id}/workflow` | Shared visibility guard plus repository push permission or admin API authorization | `triage.clean_update` validates JSON object, status enum, text lengths, date and mandatory reason fields | Not separately rate-limited | Reviewed |
| `GET /api/rules` | Public static rule catalogue | No user input or private application data | Not required | Reviewed; intentionally public |
| `GET /api/audit` | Admin API authorization | Query time filters and pagination are validated; values are not interpolated into SQL | Not separately rate-limited | Reviewed |
| `GET /api/audit.json` | Admin API authorization | Same validated audit query path as `/api/audit` | Not separately rate-limited | Reviewed |
| `GET /api/audit.csv` | Admin API authorization | Same validated audit query path; CSV is generated from structured audit records | Not separately rate-limited | Reviewed |
| `GET /api/keys` | Admin API authorization | Returns public key metadata only; secret verifiers are not returned | Not separately rate-limited | Reviewed |
| `POST /api/keys` | Admin API authorization | Name length, scope allowlist and expiry range are validated; secret shown once and PBKDF2 verifier stored | Not separately rate-limited | Reviewed |
| `DELETE /api/keys/{key_id}` | Admin API authorization | Key ID is used as a storage lookup, not SQL text; revoke is idempotent | Not separately rate-limited | Reviewed |
| `POST /api/discover` | `SCAN` scope or trusted OIDC scan | HTTP(S) validation and guarded SSRF controls cover DNS, redirects and connection peer; credential-bearing URLs are not yet redacted/rejected | Shared Postgres limiter | Fixed in PR #228: reject user-info credentials and redact secret query values |
| `POST /api/mendix/analyze` | `SCAN` scope or trusted OIDC scan | Multipart/JSON parsing, 25 MiB cap, UTF-8/JSON/root-object checks and controlled analysis errors | Shared Postgres limiter | Reviewed |
| `POST /api/outsystems/analyze` | `SCAN` scope or trusted OIDC scan | Same bounded upload and JSON validation path as Mendix | Shared Postgres limiter | Reviewed |
| `POST /api/repository/scans` | `SCAN` scope or trusted OIDC scan | 25 MiB cap; report parser validates the SecGuard report structure; persistence uses storage interfaces | Shared Postgres limiter | Reviewed |
| `GET /api/applications/{application_id}/fix-pull-request` | Shared application visibility guard | Upgrade plan is derived from stored repository scan metadata; no external write is performed | Not required | Reviewed |
| `POST /api/applications/{application_id}/fix-pull-request` | GitHub session and repository push permission; same-origin Origin check | Manifest paths are quoted for GitHub API paths; manifest edits are applied against current default-branch content; GitHub calls use structured JSON | Shared Postgres limiter | Reviewed |
| `GET /api/objectives` | Signed-in GitHub user or admin API authorization | Returns fixed objective catalogue and stored values | Not required | Reviewed; shared editing policy is intentionally broad while roles are paused |
| `PUT /api/objectives` | Signed-in GitHub user or admin API authorization | `objectives.clean` rejects unknown fields, non-numeric values, booleans and out-of-range values | Not separately rate-limited | Reviewed; residual policy documented |
| `GET/POST /api/objective-records` | Shared signed-in-user or deployment-key authorization | Visible system IDs are checked; objective metrics, target bounds, scope, owner and ISO due dates are validated; audit history is append-only and bounded | Not separately rate-limited | Reviewed; no role enforcement introduced |
| `PATCH /api/objective-records/{id}` / `POST /{id}/retire` | Shared signed-in-user or deployment-key authorization | Retired records cannot be edited; history records actor and before/after metadata | Not separately rate-limited | Reviewed |
| `POST /api/objective-gates/evaluate` | Scan API key or deployment credential | Repository identity must match both reports; incomplete or stale scan evidence fails closed; decisions include machine-readable codes and per-objective results | Not separately rate-limited | Reviewed; no report is persisted by the gate endpoint |
| `POST /api/privacy/legal-holds` | Admin API token / admin-scoped key | Requires JSON object, safe hold ID, application ID and bounded reason; application existence checked | Not separately rate-limited | Reviewed |
| `DELETE /api/privacy/legal-holds/{hold_id}` | Admin API token / admin-scoped key | Hold ID is a single route segment and storage operation is scoped to an active hold | Not separately rate-limited | Reviewed |
| `GET /api/privacy/deletions/export` | Flask admin API token guard; only Azure Easy Auth is excluded | Exports the structured deletion register; no arbitrary path or query input | Not separately rate-limited | Reviewed; regression-tested after Easy Auth exclusion |
| `GET /api/alerts` | Signed-in user or admin API authorization | Returns channel configured flags and threshold, not webhook credentials | Not required | Reviewed |
| `POST /api/alerts/test` | `can_edit`: signed-in GitHub user or admin API authorization | No caller-supplied message; sends a fixed test notification | Shared per-user Postgres limit | Fixed in PR #230 |
| `POST /api/reports/digest` | `can_edit`: signed-in GitHub user or admin API authorization | Digest generated from stored portfolio records; no caller-supplied message | Shared per-user Postgres limit | Fixed in PR #230 |
| `GET /api/applications/{application_id}/report.pdf` | Shared application visibility guard | Application ID is scoped; PDF filename is sanitised before response header construction | Not required | Reviewed |
| `GET /api/reports/portfolio.pdf` | Requires GitHub session when OAuth is enabled | Team/business-unit filters are matched against stored team records; no arbitrary filesystem path | Not required | Reviewed |
| `GET /api/applications/{application_id}/sbom` | Shared application visibility guard | Format restricted to CycloneDX/SPDX; filename component is derived from repository name and slash-normalised | Not required | Reviewed |
| `GET /api/applications/{application_id}/quality` | Shared application visibility guard | Returns stored quality/health summary only | Not required | Reviewed |
| `GET /api/repositories` | GitHub session when OAuth is enabled | Repository list comes from GitHub user permissions and registered scan records | Not required | Reviewed |
| `GET /api/applications/{application_id}/health-history` | Shared application visibility guard; repository must be readable through GitHub permissions or team membership when OAuth is enabled | Returns only persisted score snapshots for the same repository; no cross-repository history lookup | Shared per-user Postgres limit | Added in issue #101 |
| `POST /api/repositories/register` | GitHub session; repository must be visible and have push/admin permission; default branch must be main | URL must match canonical HTTPS GitHub owner/repository form; existing workflow is not overwritten | Shared per-user Postgres limit | Fixed in PR #230; workflow SHA pinning in #229 |
| `DELETE /api/repositories/{owner}/{name}/registration` | GitHub session; can remove only the current user's own registration | Owner/name are route segments; registration key is exact owner/name | Not separately rate-limited | Reviewed |
| `POST /api/repositories/refresh` | GitHub session | Refreshes repository permissions from GitHub; provider errors are normalised | Shared per-user Postgres limit | Fixed in PR #230 |
| `POST /api/repositories/{owner}/{name}/scan` | GitHub session and cached repository push/admin permission; GitHub rechecks on dispatch | Owner/name are looked up in the signed-in user's repository map; provider errors are normalised | Shared per-user and per-repository Postgres limits | Fixed in PR #230 |
| `PUT /api/repositories/{owner}/{name}/name` | GitHub session and repository write permission, or admin API authorization when OAuth is disabled | Display name validated by `application_names.name_problem`; stored name only, no shell/SQL interpolation | Not separately rate-limited | Reviewed; malformed JSON root is tracked in #224 |
| `GET /api/teams` | Signed-in GitHub user when OAuth is enabled | Returns validated stored team records | Not required | Reviewed; team membership is not an active role boundary while roles are paused |
| `PUT /api/teams` | Signed-in GitHub user or admin API authorization | Team count, label lengths, application owner/name and GitHub login formats are validated | Not separately rate-limited | Reviewed; broad shared-edit policy is intentional for now |
| `GET /api/tickets` | Signed-in user or admin API authorization | Returns provider name, configuration state and missing-setting names only | Not required | Reviewed |
| `POST /api/tickets/sync` | `can_edit`: signed-in GitHub user or admin API authorization | Uses configured provider and stored findings; no provider credentials accepted from request | Shared per-user Postgres limit | Fixed in PR #230 |
| `POST /api/applications/{application_id}/findings/{finding_id}/ticket` | Shared visibility guard plus repository push permission or admin API authorization | Application and finding are resolved within the same application; provider errors are generic to caller | Shared per-user and per-application Postgres limits | Fixed in PR #230 |
| `POST /api/applications/{application_id}/tickets/sync` | Shared visibility guard plus repository push permission or admin API authorization | Sync is scoped to the application; uses configured provider | Shared per-user and per-application Postgres limits | Fixed in PR #230 |
| `POST /api/tickets/github/webhook` | Constant-time HMAC-SHA256 signature verification with configured secret | Raw body is verified before JSON parsing; only `issues` events are applied | Shared Postgres limiter | Reviewed |

## Frontend routes

- `GET /` and `GET /<path:path>` serve static frontend assets. When GitHub OAuth is enabled, HTML pages pass through `sign_in_gate`; static assets are served through Flask's `send_from_directory` safe-path handling. The catch-all does not expose arbitrary filesystem paths.
- `/access-control.html` redirects to applications while role administration is paused.
- The frontend's browser JavaScript is checked by ESLint in CI. Existing HTML pages use classic shared scripts; ESLint's no-undef rule is intentionally disabled because references are resolved across separately loaded script files.

## Findings filed during this review

| Issue | Severity | Finding |
|---|---|---|
| [#222](https://github.com/FABRICADO08/secguard/issues/222) | High | Fixed in PR #228: credentials and sensitive query values in scanned URLs are rejected/redacted |
| [#223](https://github.com/FABRICADO08/secguard/issues/223) | Medium | Fixed in PR #230: side-effect routes use shared per-user/resource rate limits |
| [#224](https://github.com/FABRICADO08/secguard/issues/224) | Low | Fixed in PR #227: non-object and malformed JSON roots return HTTP 400 |
| [#225](https://github.com/FABRICADO08/secguard/issues/225) | High | Fixed in PR #229: generated action references are pinned to immutable SHAs and existing defaults are migrated safely |

## Residual design decisions and verification

- The full portfolio is intentionally shared among signed-in users while role enforcement is paused. Shared objectives/team editing and the related notification/ticket actions therefore remain broad by design; restore granular RBAC only under a separate approved product requirement.
- No SQL injection or shell-command injection was found in the reviewed route paths. Route modules use storage/provider interfaces; Postgres queries bind values as parameters.
- No unguarded user-controlled scan URL path was found beyond the URL-secret handling tracked in #222. DNS answers, redirects and actual peer connections are checked by the discovery transport.
- API/auth route documentation coverage is enforced by the test added for issue #204. Any future route or method added without an OpenAPI entry fails CI.
- This is a source review, not a penetration test. It does not replace live authorization tests against the production App Service or a quarterly external security assessment.

## Review completion checklist

- [x] Every registered `/api/*` route and HTTP method is listed above.
- [x] Every registered `/auth/*` route and HTTP method is listed above.
- [x] Authentication and authorization boundary recorded for each route.
- [x] Input validation, SSRF and injection exposure recorded for each route.
- [x] Rate-limit coverage recorded for each route.
- [x] Error-handling disposition recorded for each route.
- [x] Each identified finding has a separate issue with severity.
- [x] Every finding has a separate severity-labelled issue and its remediation is merged; all four issues are closed.


## Azure App Service authentication boundary

- App Service Easy Auth exclusions are only transport-level bypasses: the scan endpoints remain guarded by Flask `require_scope(SCAN)` (including trusted GitHub OIDC), and privacy export remains guarded by `require_api_token`.
