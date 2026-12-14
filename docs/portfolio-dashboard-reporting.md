# Portfolio dashboard reporting

## Reporting periods

The dashboard supports 3-, 6- and 12-month views. The selected period applies to the rating history, health-dimension trends, finding movement and scan/remediation activity. System filtering and search apply consistently to the dashboard metrics, charts, table, CSV and PDF exports.

## Ranking

Systems are ranked worst-first by:
1. Risk score, descending (0–100; higher means greater risk).
2. Critical finding count, descending.
3. High finding count, descending.
4. System name, ascending as a deterministic tie-breaker.

Security rating is a presentation conversion of the risk score and is not used as the primary ranking key.

## Coverage and comparisons

Only complete scans contribute to risk-score and health-dimension history. When the latest scan is incomplete, current dashboard risk and severity metrics retain at least the last complete baseline and may include higher newly observed severity counts; an incomplete scan can never lower the displayed risk posture. If no complete baseline exists, those metrics are marked unavailable. The portfolio rating chart includes the latest complete pre-period baseline, then updates the portfolio average at each complete scan event. Partial, failed, cancelled, unsupported and unknown scan states are labelled incomplete and are not included in the clean filter. Incomplete systems remain visible in the attention filter.

Finding movement distinguishes new, persistent, regressed and resolved findings. A severity increase is a regression; a severity reduction remains persistent. The monthly severity-posture chart carries forward the latest complete per-system counts, while the signed severity-delta table sums complete-scan changes for each month. Partial scan omissions are not treated as resolved findings or risk improvements.

## Health dimensions

Overall, security, open-source and maintainability scores use the measured 0–100 health score. Maintainability is not converted from its star rating when the measured health dimension is available. A dimension with no measurable score is shown as unavailable rather than as zero.

## Export metadata

CSV and PDF exports carry the selected filter, search term, reporting period, generation timestamp and data-freshness timestamp. Board-ready PDF reports include monthly scan/finding movement, coverage counts, ranking definitions, objective status, recommended management actions, material critical/high risks, accountable team/business-unit ownership and the filtered application table. Material-risk rows contain only the system name, severity, sanitized rule title and stable rule identifier; they never include source snippets, paths or scanner evidence. Ownership is rendered only for systems inside the caller's visible report scope and only for the selected team/business-unit filter, so unrelated assignments are not disclosed. A filter that matches no systems produces an explicit empty-state report.


## Team and business-unit ownership

Each team can be assigned an accountable GitHub login and a business unit. The owner is governance metadata only: it does not grant repository access, team membership or permission to trigger scans. Only the explicit team member list grants the existing read-only application visibility; scan execution and write operations continue to require their existing repository permissions.

The portfolio dashboard can be filtered by team, business unit or unassigned systems. The selected scope is applied to the dashboard metrics, charts, systems table and CSV/PDF exports. Applications without a team remain visible in the Unassigned roll-up and can be exported independently.

Team creation, removal, owner changes, business-unit changes, member changes and application assignment changes are written to the append-only audit log with before/after metadata. Secrets, request bodies and source evidence are not included.


## Team roll-up aggregation rules

- **Systems** counts the latest visible system records assigned to the team. A system assigned to more than one team appears in each applicable team roll-up; therefore team totals are not additive to one another or to the portfolio total.
- **Findings and severity counts** are sums of each member system's latest effective metrics. The portfolio's partial-scan safety rules remain in force, so an incomplete scan cannot make a team appear healthier by omitting findings.
- **Risk, health and maintainability** are arithmetic means over systems with a measured metric. The dashboard shows measured systems separately from total systems; missing metrics are omitted, never treated as zero.
- **Objective progress** counts each active objective/system result: met, missed or unmeasured. The total is objective-system pairs, not a count of unique objective definitions.
- **Past deadline** is the sum of overdue findings across member systems.
- **Unassigned** is a separate roll-up of systems with no team membership. It is not a synthetic team and does not grant access.
- **Empty teams** remain available in the API and settings but are hidden from the dashboard roll-up until they own a system; their measured scores are unavailable rather than zero.
