# Remediation recommendation contract

SecGuard keeps a recommendation attached to the finding and also exposes a de-duplicated application-level remediation list. The aggregate list groups only findings with the same rule ID and the same action text. Distinct recommendations emitted by the same rule remain separate. Findings without a registered action are retained with an explicit `guidance_status: unavailable`; they are not silently discarded.

## Structured fields

| Field | Meaning |
| --- | --- |
| `action` / `recommendation` | Concrete remediation action copied from the finding; `action_source` identifies that provenance. `recommendation` remains for API compatibility. |
| `rationale` | Finding description explaining why the control matters. |
| `priority`, `priority_score`, `priority_factors` | Deterministic urgency and the inputs used to calculate it. |
| `impact` | Normalized finding severity. |
| `effort` | Reviewed effort estimate when one exists; otherwise `not-estimated` with a reason. No time estimate is invented. |
| `affected_scope` | Finding count and distinct affected locations. At most 50 paths are returned; omitted paths are counted. |
| `verification` | Rule-, platform- or category-specific steps to verify the fix. Unknown cases receive an explicit manual-review procedure and note. |
| `smallest_safe_fix` | A tested minimal patch only when a rule has an evidence-backed patch template. Otherwise `not-provided` with a reason. |
| `guidance_status`, `guidance_reason` | Whether a concrete action is registered. Missing guidance remains visible and explains why it is unavailable. |
| `guidance_basis` | `heuristic` for tentative findings, `rule-based-evidence` for non-tentative findings with evidence, otherwise `unverified`. |
| `references` | Only references already attached to the finding; the recommendation engine does not invent links or package versions. |

## Priority algorithm

Priority uses only available, explicit evidence:

1. Start with the finding's existing 0–100 risk score. If it is absent, calculate the same severity/confidence score used by the risk engine.
2. Add a bounded scope bonus of 2 points for each additional distinct affected location, capped at 10.
3. Add 10 points when the finding or its evidence explicitly identifies known/high exploitability.
4. Add 10 points when the finding or its evidence explicitly identifies public/internet exposure.
5. Add 10 points when the finding or its evidence explicitly identifies a critical/high asset.
6. Cap the result at 100.

| Priority | Score |
| --- | ---: |
| P1 | 85–100 |
| P2 | 65–84 |
| P3 | 40–64 |
| P4 | 0–39 |

The score is a remediation ordering aid, not a replacement for the finding's severity or risk score. Missing exploitability, exposure or asset-criticality data receives no bonus; it is never inferred from a URL or a title. When scores tie, recommendations with a registered action sort ahead of findings without one; this does not change their priority score or hide them.

## Verification, evidence and safe guidance

Verification steps are registered at rule level where the scanner can name a meaningful check, otherwise at platform/category level. Manual fallbacks explicitly say when no rule-specific procedure exists. Verification is not a claim that an automated scanner can prove runtime security; access-control changes still require role-specific tests, and model-export findings may require runtime validation.

A tentative finding is labelled as heuristic. The recommendation engine preserves the finding's confidence and evidence, and does not turn heuristic signals into confirmed vulnerabilities. Advisory links and version data are copied only from the source finding. Effort estimates and smallest-safe-fix templates remain unavailable until reviewed and tested.

## API and UI

- Application security summaries expose the structured objects in `security.recommendations`.
- `GET /api/applications/{id}/findings/{finding_id}` returns the same structured object as `remediation`.
- The application summary and finding detail views show priority, action, rationale, impact, effort status, affected scope and verification steps.
- The legacy `recommendation` text remains available to existing API consumers.
