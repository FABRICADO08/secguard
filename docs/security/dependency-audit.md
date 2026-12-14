# Locked dependency vulnerability audit

SecGuard audits both `requirements.lock` (runtime) and `requirements-dev.lock` (development/build tooling) on pull requests, pushes to `main`, and the weekly scheduled CI run. The gate uses the pinned `pip-audit` version in the hash-locked development dependency set and the OSV vulnerability service. The audit runs against exact lockfile pins without dependency resolution and requires hashes; it does not install or rewrite the audited packages.

## What each control proves

| Control | What it provides | What it does not prove |
| --- | --- | --- |
| CycloneDX SBOM | A machine-readable inventory of the runtime components represented by the build | Whether an inventoried version has a known vulnerability |
| Dependabot | Ongoing update proposals for supported dependency ecosystems | A blocking, per-commit advisory decision against both committed lockfiles |
| Locked dependency audit | An active advisory lookup for every exact runtime and development lock entry | Exploitability in the running application or absence of undisclosed vulnerabilities |

The audit report is retained as a 90-day Actions artifact. It records each lockfile, package, installed version, advisory identifier and aliases, severity when supplied by the advisory record, fixed versions, remediation text and exception status. When the advisory feed does not supply a severity rating, the report says `unknown`; SecGuard does not invent one. The audit fails closed if the advisory service is unavailable, returns malformed data, or produces an incomplete dependency inventory.

## Accepted-risk exceptions

The only exception register is `.security/dependency-audit-exceptions.json`. It is empty by default. Each exception must contain:

- `id`: an advisory identifier (CVE, GHSA, PYSEC or another valid advisory ID)
- `package`: the exact affected package name
- `reason`: a meaningful explanation of the accepted risk (at least 10 characters)
- `owner`: the accountable person or team
- `expires`: an ISO date (`YYYY-MM-DD`)

Exceptions match both the canonical package name and the advisory's primary ID or aliases. A valid, unexpired exception is still included in the audit artifact as `accepted_exception`; it is not hidden. Expired, malformed, duplicate, or incomplete exceptions fail the gate, even if the associated advisory is not present in the current lockfiles. Remove the exception when the risk is remediated. Do not add broad package-wide or wildcard suppressions.

Example:

```json
{
  "schema_version": 1,
  "exceptions": [
    {
      "id": "GHSA-xxxx-yyyy-zzzz",
      "package": "example-package",
      "reason": "Temporary compatibility blocker with a tracked remediation plan.",
      "owner": "Application Security",
      "expires": "2027-01-31"
    }
  ]
}
```

## Test coverage and limitations

CI verifies that a known vulnerable pinned Flask fixture fails, a fixed fixture passes, valid expiring exceptions are reported, expired exceptions fail, and an unavailable OSV service fails closed. The fixture is test-only and is not part of either production lockfile.

The primary audit reflects the advisory data available from the PyPI Python Packaging Advisory Database at scan time. OSV records are queried separately to enrich severity when available; missing severity is reported as unknown. Advisory feeds can be incomplete or corrected later; a clean audit is not a guarantee that a package is free of unknown vulnerabilities. Severity is preserved from OSV metadata when available and otherwise explicitly reported as unknown. The audit does not suppress unfixed vulnerabilities automatically; accepted risk requires the reviewed exception record above.
