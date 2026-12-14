# Finding evidence, identity and lifecycle

## Finding contract

Every normalized finding carries:

- `id`: scan-record identifier (not the cross-scan identity).
- `rule_id`, `title`, `platform`, `location`: the rule and affected source/target location.
- `severity` and `confidence`: normalized risk classification.
- `description` and `recommendation`: rule rationale and remediation context.
- `evidence`: a structured JSON object owned by the rule/platform adapter. It may contain source locations, affected components, observed versions, advisory identifiers, model elements, snippets or configuration facts as applicable.
- `references`, `cwe`, `owasp`, `detected_at` and calculated `risk` metadata where available.

Confidence is normalized to `confirmed`, `firm` or `tentative`. Unknown legacy labels are mapped to `firm` for backward compatibility. Evidence is redacted for sensitive URL query values before persistence and API presentation.

## Cross-scan identity

The workflow identity is scoped to the system lineage and uses the normalized tuple `rule_id | location | title`. A finding's UUID is intentionally not used because a new scan generates a new record ID. The identity tuple is used by analyst dispositions and external ticket references, so equivalent findings retain their workflow record between scans. Rule authors must provide a stable rule ID, stable title and precise affected location; a rule that reports several distinct affected elements must give each element a distinct location.

## Lifecycle

Lifecycle metadata is stored alongside the existing JSONB triage record (or JSON-file fallback), separately from the analyst's disposition:

- `new`: first observation.
- `persistent`: observed in consecutive scans.
- `resolved`: present in the preceding scan and absent in the current scan.
- `regressed`: observed again after a resolved scan.

The API exposes `first_seen`, `last_seen`, `resolved_at`, observation count and a bounded lifecycle event history. An evidence SHA-256 fingerprint is used to detect evidence changes without duplicating potentially sensitive evidence in the audit trail. Lifecycle history is bounded to the most recent 200 events. Analyst disposition history is separately bounded to 200 changes and records actor, timestamp and before/after values.

Existing triage records are extended in place. The JSONB document shape is additive, so this change does not require a destructive database migration; records acquire lifecycle metadata on their next saved scan. Existing ticket references and dispositions are preserved.

## Dispositions and accepted-risk review

`false_positive` and `accepted_risk` require a non-empty rationale. Changes are attributed to the authenticated GitHub actor or the configured administrator API identity and retained in disposition history.

Accepted risk receives a review deadline 90 days after acceptance unless an explicit earlier `review_date` is supplied. The API and finding detail view expose `review_overdue`; an overdue record is not silently treated as remediated. Reviewers must reassess the risk and either renew the review date with a new audited update or change the disposition. Legacy accepted-risk records without a review date receive a compatibility deadline 90 days after their last recorded update.

## External tickets

Ticket references remain part of the same system-scoped workflow record. Workflow updates merge fields into the existing record rather than replacing it, preserving provider, ticket ID, URL and state across rescans. Ticket synchronization continues to use the same finding identity key.
