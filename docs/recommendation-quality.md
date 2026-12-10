# Recommendation quality and prioritisation

SecGuard keeps every emitted finding in the recommendation output. Findings with reviewed action text are actionable; findings without safe rule guidance remain visible with an explicit unavailable reason. A generic placeholder is never presented as a remediation.

## Recommendation contract

Each item in `security.recommendations` retains the compatibility fields `rule_id`, `recommendation` and `finding_count`, and adds:

- `action`, `guidance_status`, `guidance_source` and `guidance_unavailable_reason`
- `priority`, `priority_label`, `priority_score`, `priority_reasons` and `priority_factors`
- `affected_scope`, `finding_ids`, `impact` and optional evidence-backed `effort`
- `smallest_safe_fix`, `smallest_safe_fixes`, their availability status and the reason no fix is offered
- `verification_step` (first-step compatibility field) and `verification_steps` (all distinct grouped checks), each with a method, expected result and source
- `guidance_links` containing syntactically validated HTTPS references only

A missing action is represented by `guidance_status: unavailable`, a null `action` and a concrete reason explaining that no reviewed rule-specific remediation is registered. The finding is not dropped. Existing clients can continue reading `recommendation`; it remains a string and is empty only when no reviewed action exists.

## Priority model

The risk score is the finding's normalized 0–100 risk score, which already incorporates severity and confidence. If a finding does not carry a risk score, SecGuard calculates it from the canonical severity and confidence scales.

```text
priority_score = min(100,
    risk_score
    + explicit_exposure_bonus
    + explicit_asset_criticality_bonus
    + reviewed_remediation_bonus
)
```

| Factor | Contribution | Evidence rule |
| --- | ---: | --- |
| Severity and confidence | Included in the base risk score | Existing canonical finding-risk calculation |
| Public or anonymous exposure | +10 | Only explicit public/anonymous evidence flags or an explicit Anonymous/Everyone/Public role |
| Asset criticality | Low +0, medium +4, high +8, critical +10 | Only an explicit `asset_criticality` or `business_criticality` evidence value |
| Remediation availability | +5 | A reviewed rule action or an evidence-backed compatible fix is available |

Priority bands are stable: P0 Immediate (90–100), P1 High (70–89), P2 Normal (45–69) and P3 Low (0–44). Findings are sorted by priority score, severity, finding count, rule ID and action. Grouping uses the same rule and action; distinct actions remain separate and all affected locations are retained.

Exposure and asset criticality are never inferred from a URL, package name, platform or finding title. Missing factors receive no bonus and are shown as unconfirmed.

## Safe fixes, effort and impact

A smallest safe dependency fix is emitted only for `REPO-DEP-001` when the repository resolver supplies a package, an `upgrade_to` target and an explicit `breaking_upgrade: false`. Major or otherwise breaking upgrades are not described as safe. If rule-authored version guidance conflicts with the resolver target, SecGuard suppresses the action and fix and marks guidance unavailable until the rule data is reconciled. Grouped findings retain individual fix targets; a single fix is not shown as universal when it applies to only part of a group.

Effort is shown only when rule evidence contains a supported `estimated_effort` value (low, medium or high). Business impact is shown only when evidence supplies a supported business-impact value. Otherwise the UI displays that effort is not estimated and uses the finding severity/risk score as the security-impact context; it does not invent person-days or business loss.

Reference links are accepted only when they use HTTPS, have a valid host and contain no embedded credentials. This is syntactic validation; SecGuard does not claim to have live-verified the destination.

## Verification steps

Verification guidance is specific to the finding family:

- Generic web: headers, cookies, CSP, CORS, TLS, dependency, authentication and authorization checks.
- Mendix: re-scan the model and test the affected entity, microflow or page against the affected role matrix in non-production.
- OutSystems: re-export and re-scan the model, then test affected screens, APIs and entities using anonymous and authenticated roles.
- Repository dependencies and supply chain: re-scan manifests/lockfiles and verify advisory or provenance findings.
- Repository licensing: re-run licence inventory and policy evaluation.
- Repository IaC: run the scanner and the native deployment-plan/manifest validator.
- Repository source security: re-scan and add a negative regression test; secret findings additionally require credential rotation/revocation and history coverage.

When a rule has no specialized verifier, the item still includes a targeted re-scan and regression-test checklist with an explicit generic-verification source.

## Provenance

Action text comes from the finding's rule metadata or from the repository fix resolver for the narrow compatible-upgrade case. Verification steps identify whether they came from a repository rule family, a platform rule family or the generic verification checklist. Priority factors retain the exact evidence signals that contributed to the score.
