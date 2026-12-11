# Portfolio and system objectives

SecGuard keeps the original four portfolio-wide numeric thresholds for backwards compatibility. Governed objective records add named, owned, dated objectives at portfolio or individual-system scope.

## Supported metrics

| Metric | Meaning | Direction |
| --- | --- | --- |
| `max_critical` | Maximum critical findings | Lower is better |
| `max_high` | Maximum high findings | Lower is better |
| `min_maintainability` | Minimum maintainability rating (0.5–5.5 stars) | Higher is better |
| `min_health` | Minimum health score (0–100) | Higher is better |

A governed record includes a name, metric, target, scope, optional description, accountable owner, due date, lifecycle status, timestamps, actor identities and a bounded history of changes. System scope is bound to a stable platform/system key derived from a visible application, not a single scan record ID. New scans therefore remain attached to the same objective, and up to 50 historical scan measurements are retained in the progress response. Retiring a record preserves its history; retired records cannot be edited or used as active gates.

## Progress and freshness

Progress is calculated from the latest stored scan evidence. Only complete scans count. The measurement window is 30 days. Missing, incomplete, future-dated or older scans produce an explicit `unmeasured` or `stale` state; they never become a passing result.

Portfolio aggregation is deterministic:
- Critical/high finding counts are summed across visible systems.
- Maintainability and health scores are arithmetic means across systems only when every visible system has that metric measured.
- Portfolio progress is unavailable when any visible system lacks a complete scan timestamp or a required metric value. This prevents a partial portfolio from looking healthier because an unscanned system or missing metric was silently omitted.
- System objectives use only the selected system's latest complete scan.

The API exposes the measurement window, source scan ID and timestamp, freshness, actual value, target, status and aggregation rules. The applications page manages records; the system detail page shows applicable portfolio and system objectives.

## Pull-request gates

The GitHub Action continues to run its local change gate. When a same-repository pull request has a configured SecGuard server URL, API token and `objective-gate: true` input, it also submits the head/base report pair to `POST /api/objective-gates/evaluate`. The endpoint is evaluation-only: it does not persist either report. The self-scan workflow skips the objective API only for the bootstrap pull request that introduces this endpoint; subsequent pull requests enable it automatically after deployment. If enabled but the token is missing or the API is unavailable, the gate fails closed.

The gate:
1. Requires a recent server-time evaluation timestamp.
2. Requires complete head and base scans.
3. Verifies that both reports identify the same repository supplied by the workflow.
4. Applies active portfolio objectives and any system objectives bound to that registered application.
5. Returns a machine-readable decision code, reason and per-objective before/after values.

A newly missed objective fails the gate. An objective already missed on the base branch does not block unrelated changes, consistent with the existing debt-tolerant change gate. Missing, stale or incomplete evidence fails closed. There is no bypass/override endpoint in this phase; no unrecorded override can silently change a decision.

## Audit and access

Create, update and retire operations store actor, timestamp, action and bounded before/after values in the objective history. The normal audit log also records the API action. Access continues to use the existing shared signed-in-user/deployment-key model; this feature does not introduce role enforcement.
