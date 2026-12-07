# Shared rate-limit policy for side-effect routes

SecGuard uses the shared Postgres-backed fixed-window limiter for routes that can initiate costly work or external side effects.

## Default budgets

- Default budget: **10 requests per 60 seconds per route and authenticated GitHub user**.
- Repository- and application-scoped routes also consume a second **10 requests per 60 seconds per resource** budget.
- The authenticated identity is the normalised GitHub login. Requests without a GitHub session (API-token/OIDC automation and signed webhooks) fall back to the trusted request source IP.
- A request is allowed only when both the user-level and resource-level counters (where applicable) have capacity.
- A rejected request returns HTTP 429 and a `Retry-After` header. If the shared Postgres limiter is unavailable, production fails closed with HTTP 503 and `Retry-After: 30`.

The counters use the existing atomic Postgres upsert, so limits are shared across workers and App Service instances. They are not in-process counters.

## Routes covered

| Route | Budget scope |
|---|---|
| `POST /api/repositories/register` | Per authenticated user |
| `POST /api/repositories/refresh` | Per authenticated user |
| `GET /api/repositories/{owner}/{name}/scan/status` | Per authenticated user and repository |\n| `POST /api/repositories/{owner}/{name}/scan` | Per authenticated user and repository |
| `POST /api/tickets/sync` | Per authenticated user |
| `POST /api/applications/{application_id}/findings/{finding_id}/ticket` | Per authenticated user and application |
| `POST /api/applications/{application_id}/tickets/sync` | Per authenticated user and application |
| `POST /api/alerts/test` | Per authenticated user |
| `POST /api/reports/digest` | Per authenticated user |

Existing limits remain in place for URL discovery, Mendix/OutSystems analysis, repository report ingestion, fix-PR creation and the signed GitHub ticket webhook.

## Verification

- Unit tests assert the user and resource key shapes, IP fallback for unauthenticated automation, 429 responses and `Retry-After`.
- The existing real-Postgres shared-budget test continues to verify atomic enforcement across independent limiter clients.
- The deployment readiness gate continues to require Postgres storage health; production does not fall back to per-process counters.
