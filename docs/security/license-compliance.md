# Dependency licence compliance policy

SecGuard preserves the registry's raw licence value and expression, normalised SPDX options where recognised, registry provenance and observation time. A custom or missing licence remains visible as unknown; it is never silently counted as compliant.

## Policy sources and scope precedence

A repository can define rules in `.secguard/license-policy.json`. Portfolio and system rules are managed centrally through `GET/PUT /api/portfolio/license-policy`. The same schema supports four scopes, evaluated from most specific to broadest:

1. `package`: exact `ecosystem:package` target (or package name).
2. `repository`: repository full name such as `owner/repo`.
3. `system`: stored application ID or system name.
4. `portfolio`: `*` or `portfolio`.

The most specific matching scope wins; when multiple rules match at that scope, deny takes precedence over review, which takes precedence over allow. An active exception overrides a rule only when its scope is at least as specific as the matching rule. Rules can match licence categories, SPDX identifiers, ecosystems and package names.

## Repository policy example

```json
{
  "version": 1,
  "default": "allow",
  "rules": [
    {
      "id": "deny-network-copyleft",
      "scope": "repository",
      "target": "acme/payments-api",
      "outcome": "deny",
      "categories": ["network-copyleft"],
      "reason": "Network copyleft requires approval for this product."
    },
    {
      "id": "review-custom-licences",
      "scope": "package",
      "target": "npm:internal-widget",
      "outcome": "review",
      "ecosystems": ["npm"],
      "packages": ["internal-widget"],
      "reason": "Confirm the supplier terms before distribution."
    }
  ],
  "exceptions": [
    {
      "scope": "package",
      "target": "npm:legacy-widget",
      "ecosystem": "npm",
      "package": "legacy-widget",
      "license_id": "GPL-3.0-only",
      "reason": "Temporary migration exception approved by legal.",
      "owner": "platform-security",
      "expires": "2027-01-01"
    }
  ]
}
```

Rules require a unique ID, scope, target, allow/deny/review outcome and rationale. Selectors can constrain categories, SPDX IDs, ecosystems and package names. A rule with no selectors must explicitly set `all: true`. An invalid repository policy file fails the scan rather than silently falling back to an allow policy.

Exceptions require an owner, rationale of at least ten characters and an ISO expiry date. Expired exceptions are ignored. An exception with `license_id` applies only when the dependency has that single SPDX licence; omit it only when the exception intentionally covers every licence expression for the package. Portfolio policy updates record actor, timestamp, previous and new policy hashes, and re-evaluate stored repository systems. Repository policy changes are auditable through Git history. Applied exceptions remain in dependency evidence with owner, rationale and expiry.

## Evaluation and CI

Every direct and transitive dependency is evaluated. Permissive and public-domain licences use the configured default when no rule matches. Strong/weak/network copyleft, non-commercial, missing and unrecognised licences require review unless an explicit policy rule or active exception resolves them. An explicit deny rule produces a policy violation; review produces a review-required result.

SPDX `OR` expressions are evaluated as alternatives: a permitted alternative can satisfy a category policy. SPDX `AND` expressions retain the most restrictive obligation. Dual-licence traps remain separately reported. Free-text custom licences are preserved verbatim and classified as unknown until mapped.

The repository scan report includes per-dependency outcome, matched rule IDs, rationale, exception evidence and observation time. Default review-required statuses (including unknown licences) remain visible in scan details, reports and portfolio totals without generating a medium finding for every dependency; an explicit review rule generates a finding, and deny outcomes always generate policy findings. The open-source portfolio groups violations, review-required dependencies and exceptions by system and library. The deterministic CI gate is opt-in:

```bash
python -m backend.repository gate --report head.json --baseline base.json --fail-on-license-violations
```

The equivalent workflow setting is `SECGUARD_FAIL_ON_LICENSE_VIOLATIONS=true`. When enabled, newly introduced deny outcomes fail the gate; violations already present in the base report do not fail the pull request. Review-required results remain visible but do not fail unless a policy explicitly denies them.

## Limitations

SPDX expression parsing is best-effort and does not replace legal interpretation. Dual licensing, linking exceptions, custom licences, non-standard registry strings and incomplete transitive metadata may need human review. Registry metadata is a snapshot, not a legal opinion or proof of the exact terms attached to every distributed artifact.
