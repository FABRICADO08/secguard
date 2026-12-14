# Dependency remediation and pull requests

SecGuard's dependency fix action is deliberately **manual and opt-in**. A signed-in user with write access selects the fix action for a scan. SecGuard creates a dedicated branch and pull request using that user's GitHub token; it does not push directly to the repository's protected default branch and does not run unattended upgrades.

## Supported declarations

| Ecosystem | Supported manifest | Supported declaration | Notes |
|---|---|---|---|
| PyPI | `requirements*.txt` | Direct exact pins such as `package==1.2.3` | Requirement syntax is preflight-validated. |
| npm | `package.json` | Direct exact, caret or tilde versions | JSON syntax and dependency sections are validated. |

Only direct dependencies with a known advisory remediation target and a declaration that still matches the scanned version are proposed. SecGuard prefers the smallest non-breaking fixed version when advisory metadata provides one; otherwise the PR marks the major upgrade for manual compatibility review. Advisory identifiers and the source manifest are listed per package.

Transitive dependencies, ranges SecGuard cannot safely rewrite, GitLab, Poetry, Pipfile, pyproject.toml, requirements lockfiles, package-lock.json, yarn.lock and pnpm-lock.yaml are not automatically modified. A stale or conflicting declaration is skipped; if no safe edits remain, no branch or PR is created.

## Validation performed before PR creation

- Every edited npm manifest is parsed as JSON, dependency sections are checked to be objects, and duplicate package declarations across dependency sections are checked for compatible exact/caret/tilde ranges.
- Every edited Python requirements file is parsed with the Python packaging requirement parser, and same-package constraints in that file are checked against the proposed fixed version. Pip options, external includes/constraint files, URLs and hash lines are not rewritten or recursively expanded; review referenced files manually.
- Any syntax-validation failure aborts before a branch is created.

## Checks intentionally left to repository CI

SecGuard does not install or resolve the updated dependency tree and does not run the target repository's test suite before opening the PR. It does not regenerate lockfiles. The PR body lists the preflight checks that passed and the checks skipped, and explicitly asks maintainers to regenerate the matching lockfile and review CI results before merging.

## Safety, audit and recovery

- The operation requires an authenticated GitHub user and write permission for the selected repository.
- Edits are based on the current default-branch manifest, not stale scan-time contents.
- Updates are grouped by manifest, while every package and advisory remains visible in the PR table.
- GitHub API refusals, existing fix branches, stale declarations and manifest validation failures return explicit errors.
- If committing or opening the PR fails after branch creation, SecGuard attempts to delete the temporary branch.
- The PR is authored using the user's GitHub token; SecGuard does not commit directly to the protected branch.
