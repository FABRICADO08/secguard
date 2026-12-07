# Generated repository workflow action pinning

SecGuard installs `.github/workflows/secguard.yml` into registered repositories. The generated workflow uses immutable 40-character commit SHAs for both `actions/checkout` and `FABRICADO08/secguard`; it does not execute either action from a moving branch or tag.

## Existing installations

When a repository is registered again, SecGuard reads the existing workflow. It updates only these exact default-generated references when present:

- `actions/checkout@v4` to the reviewed checkout commit SHA.
- `FABRICADO08/secguard@main` to the reviewed SecGuard action commit SHA.
- The generated checkout's exact `ref: main` line to `ref: ${{ github.event.repository.default_branch }}` so the workflow follows the repository's configured default branch.

The update uses the file SHA returned by GitHub's contents API and commits only the changed workflow file. All other content is preserved byte-for-byte, including custom steps, comments, inputs, permissions and user-specific settings. Custom action references and customer-owned checkout refs are not rewritten. SecGuard never replaces the complete workflow merely to pin these defaults.

If GitHub does not return the current file SHA or refuses the targeted update, registration reports a controlled error and does not overwrite the workflow.

## Custom action references

The repository status endpoint reports `immutable_actions`. A value of `false` means at least one remaining `uses:` reference is not a 40-character commit SHA. This can include a customer-added action reference; SecGuard does not silently rewrite custom actions. Repository owners should review and pin those references themselves.

## Updating the pinned revisions

A SecGuard maintainer must review the upstream release/commit, update the SHA constants in `backend/security/github_workflow.py`, update the workflow contract tests, and run the complete CI/self-scan before merging. Never move an existing SHA to a different commit.
