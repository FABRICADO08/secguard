# Repository scanning limits and execution policy

For parser and analysis capability details, see the [package ecosystem and reachability matrix](package-ecosystem-support.md) and the [repository analysis coverage guide](repository-analysis-coverage.md), which documents IaC rule coverage, quality metrics and known limitations.

SecGuard repository scans are executed by the repository's GitHub Actions runner. The installed workflow checks out the complete `main` history, recursively checks out submodules, and supports scheduled, manual and `main`-push triggers. Pull-request and non-main-branch runs are intentionally disabled; all scan triggers call the same pinned SecGuard action.

## Supported onboarding

- Repository URLs must be HTTPS URLs on `github.com`, in `owner/repository` form (optional `.git` suffix and trailing slash are accepted).
- The signed-in GitHub user must have repository read access; registration and scan dispatch require write access.
- The repository default branch must be `main`. A repository with another default branch is reported as unsupported rather than scanned from an ambiguous ref.
- Public and private repositories are supported through the signed-in user's GitHub permissions.
- Monorepos are scanned recursively. Generated/dependency directories such as `.git`, `node_modules`, `vendor`, `build`, `dist`, `.venv`, `Pods` and `target` are excluded.
- Submodules are checked out recursively. Private submodules must be accessible to the workflow's checkout credentials; checkout failure fails the workflow with a visible step failure.

## Resource boundaries

The scanner uses deterministic traversal and does not follow symlinks. The current hard limits are:

| Resource | Limit | Behaviour when exceeded |
| --- | ---: | --- |
| Repository files visited | 50,000 | Scan fails with a resource-limit error |
| Directory depth | 40 levels | Scan fails with a resource-limit error |
| Individual dependency manifest | 10 MiB | Scan fails with a resource-limit error |
| GitHub Actions scan job | 60 minutes | GitHub Actions marks the run timed out |
| Git-history secret scan | Enabled by the composite Action by default; 1,000 commits / 120 seconds maximum | The Action scans full checkout history unless `skip-history: true` is explicitly set. A shallow checkout, commit cap, timeout or explicit opt-out marks the report partial |

A limit failure returns a non-zero scanner exit code. The composite action skips SARIF publication, PR review and baseline gating for a failed scan, and the workflow run is reported as failed. A failed scan is never ingested as a clean result.

## Network retries and cancellation

Package-registry GET and OSV batch POST requests use three retries with exponential backoff and honour `Retry-After` for HTTP 429, 500, 502, 503 and 504 responses. A final unavailable advisory lookup is reflected as partial coverage when versioned dependencies exist. The composite GitHub Action enables Git-history secret scanning by default and checks at most 1,000 commits and 120 seconds; `skip-history: true` explicitly opts out. The standalone CLI remains opt-in through `--history` or `history.enabled: true`, and `--no-history` overrides configuration. Shallow checkouts, a commit cap, a timeout or disabled history are recorded as partial coverage. A scan that skips deleted-secret analysis must never be presented as fully complete.

A newer run for the same repository/ref supersedes and cancels the previous in-progress run (`concurrency.cancel-in-progress: true`). The scan-status API reports cancelled runs separately from failed runs and exposes failed step names without returning log contents or secrets.

## Secret detection configuration

Repository secret scanning combines built-in provider patterns with high-entropy credential candidates in credential-like assignments. Entropy detection is enabled by default and is configurable in `.secguard/secrets.json` or organisation-wide `SECGUARD_SECRET_CONFIG_JSON`: set `entropy.enabled`, `entropy.threshold` (2.5–5.5) and `entropy.minimum_length` (16–128). Defaults are 4.2 bits per character and 24 characters. These bounds are validated and covered by positive, negative and placeholder fixtures. Reports retain the rule kind, file and line, never the matched value.

A repository may add up to 50 custom patterns in `.secguard/secrets.json`:

```json
{
  "patterns": [
    {
      "name": "Acme deployment token",
      "regex": "ACME-[A-Z0-9]{20}"
    }
  ]
}
```

Custom expressions are deliberately limited to a safe subset: patterns are at most 200 characters, use no groups, lookarounds, backreferences or unbounded quantifiers, and bounded quantifiers may not exceed 512. Invalid entries are ignored rather than executing potentially expensive expressions. The same configured patterns are applied to the working tree and, when enabled, bounded Git history. Omitted pattern ids are derived from the name and omitted versions default to 1. Do not place real credential values in this configuration.

CI runs `scripts/benchmark_secret_detection.py` against the Python Flask, Node API, monorepo and offline Python repository fixtures. It records files/lines scanned, elapsed milliseconds, synthetic true positives, false positives, false negatives and precision. Each clean baseline must produce zero secret findings; after adding one synthetic high-entropy credential and one placeholder, the scanner must report exactly the credential and ignore the placeholder. The JSON result is uploaded as the `secguard-secret-detection-benchmark` workflow artifact.

A reviewed secret line may use `secguard-secret-ignore expires=YYYY-MM-DD reason=...` in its comment. The expiry date must be today or later and the reason must contain at least ten characters; expired, malformed or reason-free suppressions are ignored. Generic `nosec`/`secguard-ignore` comments do not suppress secret findings. Rotate any exposed credential before adding a suppression.

## Scan outcomes

- `completed`: analysis completed with the reported coverage.
- `partial`: one or more analysis areas could not be completed; limitations and coverage are included in the report.
- `unsupported`: repository/ref/workflow configuration or dependency ecosystem is outside the supported analysis policy. Unsupported manifests and repositories with no supported source/manifest are not ingested.
- `failed`: scan execution or a configured hard resource limit failed.
- `cancelled`: GitHub Actions cancelled a superseded or manually cancelled run.

The Applications page and scan-status API expose workflow progress, commit/ref/event provenance, coverage by ecosystem (including resolved/unresolved dependencies and advisory state), Git-history coverage, failed steps and a direct GitHub Actions run link. A successful workflow may still produce a `partial` repository report; workflow success and analysis completeness are separate states.


## Supply-chain risk signals and repository policy

Supply-chain indicators are heuristics, not proof that a package is malicious. A typo-similarity match is based on an explainable edit/look-alike technique against an ecosystem-specific set of widely used package names; package owners and ecosystem naming rules are considered to avoid obvious namespace collisions. Similar names outside that reference set are not classified as typosquats. Newly published/low-adoption, stale-release, archived-upstream and concentrated-maintainer signals describe observable risk factors only. Popularity and maintainer count must never be interpreted as a verdict about intent.

Where registry metadata is available, findings include the ecosystem registry as their source and the scan's `observed_at` timestamp. Upstream activity evidence identifies the GitHub API as its source. The single-maintainer signal is emitted only when trusted package-registry metadata explicitly reports exactly one maintainer account. GitHub contributor counts are not treated as maintainer counts, and two-or-more, missing or unavailable registry values do not trigger the rule. The finding is informational and tentative because registry publisher metadata is an imperfect proxy for the broader project maintainer community. Missing registry or upstream metadata remains unknown; it is not converted into a negative finding. Heuristic findings retain tentative/firm confidence and remain distinct from OSV-confirmed vulnerability records.

Repositories may tune thresholds in `.secguard/supply-chain.json`:

```json
{
  "version": 1,
  "thresholds": {
    "new_package_days": 90,
    "low_adoption_weekly_downloads": 1000,
    "unmaintained_years": 2,
    "minimum_commits_per_year": 5
  },
  "suppressions": [
    {
      "ecosystem": "pypi",
      "package": "example-lib",
      "rules": ["REPO-SUP-002"],
      "reason": "Approved internal package; owner reviewed metadata.",
      "expires": "2027-01-01"
    }
  ]
}
```

Thresholds are bounded and invalid values fall back to defaults. Suppressions require an ecosystem, exact package, supported supply-chain rule IDs, a rationale of at least ten characters and an ISO date expiry. Expired entries are ignored. Applied suppressions are included in the scan report with their rationale and expiry. Keep this file in version control: its commit history is the review/audit trail for policy changes. A suppression affects only the listed heuristic rule/package pair; it does not suppress OSV advisories or confirmed vulnerability findings.


Maven coordinates are compared as group-and-artifact identities: a look-alike group can be flagged, while artifact-name similarities inside the same group are treated as owner-controlled and excluded. Pub.dev's short common package names use a four-character minimum for one-edit similarity; these remain heuristic signals and should be reviewed against registry metadata.


## Secure GitHub Actions result uploads

The SecGuard action requests a short-lived GitHub Actions OIDC token with the stable audience `api://secguard`. The API validates the token signature, issuer, audience, repository registration, the repository's recorded default-branch ref, allowed event and exact workflow identity before accepting a report. Legacy action versions using the public server URL as their audience remain accepted where the request host matches.

A repository must first be registered in the SecGuard application. The upload workflow must be `.github/workflows/secguard.yml` on the repository's configured default branch and run from `schedule`, `push` or `workflow_dispatch`. Pull-request and non-default-branch scans do not upload into the production portfolio. The action evaluates the default branch from the GitHub event payload instead of hardcoding `main`. SecGuard's own production self-scan also runs from `workflow_run` after a successful Azure deployment so report uploads do not race an App Service restart; this event is accepted only for the exact trusted `secguard.yml` workflow on the recorded default branch.

If the API rejects an OIDC token, the action does not silently fall back to a configured long-lived API token. The response contains a safe reason code such as `repository_not_registered`, `oidc_audience_mismatch`, `workflow_not_main` or `workflow_file_not_allowed`; the token and its claims are never returned. Register the exact repository or correct the workflow identity, then rerun the scan. Non-GitHub callers must use an active API key with the scan scope. Upload requests retry bounded transient HTTP failures, connection resets and connect/read timeouts with backoff, minting a fresh short-lived OIDC token for every retry. A report fingerprint is serialized with a PostgreSQL session-level advisory lock across App Service workers; local development uses a process lock. If an identical report is already being stored, the endpoint returns a retryable 503. A completed fingerprint is replay-safe only after both the application record and findings have persisted, so a lost HTTP response does not create duplicate scan history or repeat downstream notification side effects. Structured application errors and rejected OIDC identities are not retried or bypassed.
