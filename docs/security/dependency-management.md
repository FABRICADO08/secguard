# Dependency and workflow supply-chain management

## Python dependencies

- Keep direct runtime dependencies in `requirements.in` and development/build tools in `requirements-dev.in`. The `requirements.txt` and `requirements-dev.txt` files are installer entry points that include the corresponding hash-locked files.
- Treat `requirements.lock` and `requirements-dev.lock` as the reproducible, hash-verified installation inputs. Regenerate them with the pinned pip-tools workflow when either input manifest changes; review and commit the resulting lock diff together with the manifest change.
- CI and release builds install with `pip --require-hashes`; a version pin without an accepted artifact hash is not sufficient for those builds.
- Pin every direct dependency to an exact version. Do not use floating ranges for production dependencies.
- Dependabot checks pip dependencies weekly and proposes reviewed update pull requests.
- Review transitive changes, release notes, license changes and known advisories before merging.
- Keep the production SBOM generated from the resolved runtime environment; do not infer the deployed dependency set from direct pins alone.

## GitHub Actions

- Every third-party `uses: owner/action@...` reference must use a full 40-character commit SHA. Keep the upstream version as a comment for readability.
- Dependabot checks GitHub Actions weekly. Review the release notes and permissions before accepting a SHA update.
- Keep permissions job-scoped and explicit; do not grant elevated permissions at workflow scope. Grant `id-token: write` only to jobs that request an OIDC token, `security-events: write` only to code-scanning publishers, and `pull-requests: write` only to jobs that post review comments. CI test, secret-scan and SBOM jobs receive read-only contents access (the secret scanner also needs pull-request read access).
- Use Azure OIDC federation instead of long-lived Azure client secrets.
- Set checkout `persist-credentials: false` unless a workflow step explicitly needs authenticated git operations.
- Local actions from this repository (for example `uses: ./`) are not third-party references and are versioned with the repository commit.

See [advisory and end-of-life intelligence](advisory-intelligence.md) for OSV provenance, freshness, version matching and outage behavior.

## Vulnerability triage

1. Review Dependabot and GitHub Security alerts at least weekly.
2. Prioritise exploitable runtime dependencies and critical/high advisories first; record affected package, version, reachability, exposure and owner.
3. Update to the smallest safe compatible release, run tests and the offline self-scan, regenerate the SBOM and inspect the dependency diff.
4. If no safe upgrade exists, record the reason, compensating controls, owner and next review date.
5. Re-open the review when a new upstream release or advisory changes the risk.

## Security checks

Pull requests run CodeQL, Gitleaks, the full test suite, offline self-scan, lock generation/verification and the SBOM generation job. Published GitHub releases run the release SBOM workflow, which records the release tag and source commit in the CycloneDX metadata and uploads the SBOM as a durable release asset. The repository scanner also analyses its own dependency and source inventory. A green test suite does not replace dependency-advisory review.

## Active vulnerability auditing

The hash-locked runtime and development dependency sets are audited separately against the PyPI Python Packaging Advisory Database by the scheduled and commit-triggered CI gate. This active advisory lookup complements, but does not replace, the runtime SBOM and weekly Dependabot updates. The audit tool is pinned in `requirements-dev.in` and `requirements-dev.lock`; the audit consumes exact lock entries with hash enforcement and no dependency resolution. See [the locked dependency audit policy](dependency-audit.md) for the exception schema, fail-closed behaviour, retained evidence and known limitations.
