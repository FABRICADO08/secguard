# Generated repository workflow action pinning

SecGuard installs `.github/workflows/secguard.yml` into registered repositories. The generated workflow uses immutable 40-character commit SHAs for `actions/checkout` and `FABRICADO08/secguard`; it does not execute either action from a moving branch or tag.

## Existing installations and manual scan preflight

When a repository is registered or a user selects **Run scan**, SecGuard reads `.github/workflows/secguard.yml` from that repository's configured default branch. It updates only recognised generated defaults:

- `actions/checkout@v4` to the reviewed checkout commit SHA.
- A known legacy `FABRICADO08/secguard` action pin (including `main` and previously published SecGuard SHAs) to the current reviewed action SHA.

The update uses the file SHA returned by GitHub's contents API and commits only the changed workflow file. All other content is preserved, including customer-added steps, comments, inputs, permissions and repository-specific settings. Custom action references are not rewritten. SecGuard never replaces the whole workflow simply to refresh its own action pin.

Before a manual dispatch, SecGuard verifies that the workflow has:
- a daily `schedule` trigger;
- a `workflow_dispatch` trigger;
- `id-token: write` and the SecGuard server upload input;
- checkout of the repository's configured default branch; and
- the current SecGuard action SHA.

If any required capability remains missing, the API returns `workflow_not_ready` with the exact missing capabilities and does not dispatch a scan. A failed or unavailable GitHub contents request also prevents dispatch; SecGuard does not report that a scan started when it could not inspect the workflow.

If GitHub does not return the current file SHA or refuses a targeted update, SecGuard reports a controlled error and does not overwrite the workflow.

For existing portfolios, **Manage systems → Refresh scan workflows** checks registered repositories in batches of 25. It updates only repositories where the signed-in account still has write access and reports inaccessible, failed or incomplete workflows separately. The per-repository **Run scan** action still performs its own final preflight immediately before dispatch.

## Custom action references

The repository status endpoint reports `immutable_actions`. A value of `false` means at least one remaining `uses:` reference is not a 40-character commit SHA. This can include a customer-added action reference; SecGuard does not silently rewrite custom actions. Repository owners should review and pin those references themselves.

## Updating the pinned revisions

A SecGuard maintainer must review the upstream release/commit, update the SHA constants in `backend/security/github_workflow.py`, update the workflow contract tests and standalone `integrations/github/secguard.yml` template, and run the complete CI/self-scan before merging. Never move an existing SHA to a different commit.
