# GitHub branch protection and required SecGuard checks

SecGuard can publish a pull-request check and explain its result. It does **not** create, edit or enforce repository rulesets or branch-protection settings. A repository administrator must configure those settings in GitHub.

## 1. Install the pull-request workflow

Copy [`integrations/github/secguard-pr.yml`](../../../integrations/github/secguard-pr.yml) into the application repository as:

```text
.github/workflows/secguard-pr.yml
```

The workflow:
- Runs only for `pull_request` events targeting `main`.
- Checks out the PR merge ref with full history so the action can compare the PR with its base.
- Uses immutable 40-character action references.
- Runs the repository scan, baseline comparison and objective/policy gate.
- Uses read-only `contents: read` plus `pull-requests: write` and `security-events: write` for optional inline review and SARIF.
- Does not pass repository secrets or upload PR reports to the SecGuard server. The composite action suppresses SARIF/review write operations for fork-originated PRs; the deterministic scan and gate still run.

The workflow job is explicitly named **SecGuard PR gate**. That is the check-run name to require in branch protection. Do not require the daily/manual workflow's schedule or push-only job as a pull-request check.

## 2. Configure a ruleset for the default branch

A repository administrator should:

1. Open the repository's **Settings → Rules → Rulesets** (or **Settings → Branches** for classic branch protection).
2. Create a branch ruleset targeting the default branch, normally `main`.
3. Enable **Require a pull request before merging** and choose the required approval policy for the repository.
4. Enable **Require status checks to pass**.
5. Open a test pull request and wait for the SecGuard workflow to publish its check. Select **SecGuard PR gate** from the check list. If it is not listed yet, save/exit, run a test PR, and return after GitHub has observed the check at least once.
6. Optionally enable **Require branches to be up to date before merging**. This causes checks to be re-evaluated against the current base and may require an update/re-run after `main` advances.
7. Keep bypass actors to the smallest approved set. Record who may bypass, under which incident/release conditions, the required rationale and the audit/review process.
8. Save the ruleset and verify it against a test PR that should pass and one that intentionally exercises a failing gate in a non-production test repository.

Select the check produced by GitHub Actions, not a similarly named check from another integration. Do not add a required context that is only produced by `push`, `schedule` or `workflow_dispatch`; those events do not run for PRs.

## 3. Understand check outcomes

| Diagnostic | Meaning | What to do |
| --- | --- | --- |
| `passed` | SecGuard PR scan and gate completed successfully. | Continue normal review. |
| `pending` | The workflow is running or has not published its job check yet. | Wait for the workflow; do not bypass a pending check. |
| `missing_check` | No `SecGuard PR gate` check exists for the supplied commit. | Confirm the workflow file, enabled Actions, branch filter, workflow permissions and exact commit SHA. |
| `skipped_workflow` | GitHub skipped the workflow or required job due to event filters/conditions. | Inspect the workflow run's event, branch filter and `if:` expressions. |
| `scan_failed` | The scan step or configured `fail-on` threshold failed. | Inspect the SecGuard report and scan step; fix the finding or correct an intentionally configured threshold. |
| `policy_failed` | The scan completed, but the pull-request baseline/objective gate rejected the change. | Review the gate summary, new findings, rating delta and objective results. |
| `cancelled` | A run was cancelled, commonly because a newer commit superseded it. | Wait for the latest commit's check to complete. |
| `check_failed` / `unknown` | The check failed outside the recognised scan/gate steps or returned an unsupported conclusion. | Open the linked Actions run and inspect its failed step. |

A successful GitHub workflow does not imply that analysis coverage is complete: a report may still be marked `partial` when a scanner lacks metadata or cannot analyse an input. Review the report's coverage limitations as part of the security review.

## 4. Query SecGuard's commit-level diagnostic

After signing in to SecGuard with an account that can read the repository, query:

```http
GET /api/repositories/{owner}/{repo}/required-check-status?sha={40-character-commit-sha}
```

The response contains `diagnostic.state`, a human-readable `diagnostic.message`, the required check name, conclusion and a GitHub details URL when a check exists. Supported states include `passed`, `pending`, `missing_check`, `skipped_workflow`, `scan_failed`, `policy_failed`, `cancelled` and `check_failed`.

This endpoint reads GitHub check runs and workflow jobs for the supplied commit. It reports what GitHub observed; it does not read or modify the repository's ruleset configuration and cannot prove that the administrator selected the check as required.

## 5. Permissions and fork behaviour

- `contents: read` is sufficient for checkout and local analysis.
- `pull-requests: write` is needed only for optional inline review comments.
- `security-events: write` is needed only for SARIF upload.
- Fork-originated pull requests receive GitHub's restricted token permissions. SecGuard skips SARIF upload and inline review for forks, while still running the scan and gate. Never switch to `pull_request_target` merely to obtain write permissions for untrusted code.
- The PR workflow does not need `id-token: write` or a long-lived SecGuard API token because PR results are not uploaded to the SecGuard server.
- If a repository disables Actions, restricts the workflow, or blocks required permissions, the check may be missing or skipped. Resolve the configuration rather than weakening the gate.

## 6. Rollout and recovery

1. Install the workflow and run it on a test PR before making the check required.
2. Confirm both a passing run and an intentional policy failure are visible.
3. Add the check to the ruleset only after the check name is present and stable.
4. If GitHub reports a missing check, verify the workflow path is `.github/workflows/secguard-pr.yml`, the event is `pull_request`, the target branch matches, and the latest commit SHA is the one being checked.
5. If a check is skipped, inspect the workflow run event and job conditions. Do not treat a skipped check as a pass.
6. If a scan fails, inspect the `Scan` and `Apply fail-on threshold` steps. If policy fails, inspect `Pull-request gate` and the gate summary.
7. Re-run after correcting configuration or updating the PR. Use a bypass only when the repository's documented emergency policy permits it; record the actor, rationale, incident/change reference and follow-up validation.

GitHub administrators own ruleset creation, bypass configuration and recovery. SecGuard intentionally does not claim administrative control over those settings.
