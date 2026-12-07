# Advisory and end-of-life intelligence

## Source inventory and precedence

| Data | Primary source | Lookup strategy | Provenance exposed |
|---|---|---|---|
| Repository package vulnerabilities | [OSV](https://osv.dev/) | Query the OSV batch endpoint for every versioned dependency during each repository scan; fetch full records by advisory ID | OSV ID/URL, aliases, published/modified timestamps, fetch timestamp, affected range types, references, severity and fixed versions |
| Curated browser/server component advisories | NVD CVE records | Versioned in-repository data for components discovered by URL and response-header scans | NVD record URL, source name and local review date |
| Component end-of-life or maintenance mode | Official project/vendor lifecycle documentation | Versioned in-repository records; reviewed quarterly | Source name, source URL, unsupported boundary and local review date |

OSV is the primary package-advisory source. When a query returns both a GitHub Security Advisory (GHSA) and a PYSEC/CVE alias, GHSA is processed first and aliases are deduplicated into one finding. Independent advisory IDs remain separate. Severity uses the OSV database-specific severity value when present, then a CVSS v3 score, and finally a conservative medium fallback. Withdrawn records are ignored.

Only OSV ECOSYSTEM and SEMVER affected ranges are currently interpreted. Other range types are preserved in unsupported_range_types; the scan reports partial advisory coverage rather than silently implying complete matching. Fixed versions are sorted using the package ecosystem comparator, and the smallest later release that clears all known ranges is selected as the remediation target.

## Version handling

- PyPI uses packaging.version, including PEP 440 prereleases and epochs.
- Maven qualifiers such as Final, Release, GA, Snapshot, RC, M and alpha/beta are normalized before comparison. Maven interval and union ranges are supported.
- npm, Go, NuGet, Cargo, RubyGems, Packagist, Pub, Swift and CocoaPods use the normalized semantic-version comparison supported by the repository version module.
- Invalid versions/ranges fail closed: they are not treated as a match and are covered by regression fixtures.

## Freshness and outage behavior

OSV is queried live for each scan; there is no stale local advisory cache. Every report includes advisory_sources.osv with:
- checked_at: when the scan queried OSV;
- latest_record_modified_at: newest upstream advisory modification timestamp among records fetched;
- status: available, partial, unavailable, disabled or not_applicable;
- query, batch, fetch, match and unsupported-range counts.

A failed OSV batch or detail fetch is not represented as a clean advisory result. The scan retains any successfully retrieved findings and marks coverage partial or unavailable; statistics.advisory_coverage_complete is false in those cases. Disabled means the scanner was explicitly configured not to query the source, while not_applicable means no dependency had a resolvable version.

The OSV service is queried at scan time, so the effective refresh cadence is every repository scan. The upstream modified timestamp and local checked_at are both retained to distinguish source freshness from the last successful check. Application Health and the portfolio open-source view display source identity, aliases, upstream modification time and incomplete-coverage status.

The curated component advisory and EOL datasets are reviewed quarterly. Each record carries a source URL and last_reviewed date; CI rejects a curated record whose review date is more than 120 days old. Quarterly review must verify that the first-party source remains reachable and still supports the stored boundary/status, not merely refresh the date. Changes to the affected/fixed boundary, severity, lifecycle state or source URL must update the record and its positive/negative fixtures in the same change.

## Offline fixtures and verification

tests/fixtures/osv/ contains pinned OSV-shaped records for PyPI, npm, Go, Maven, NuGet, crates.io, RubyGems, Packagist, Pub, SwiftURL and CocoaPods. Tests inject a fake batch poster and record fetcher, so CI validates aliases, version ranges, fixed releases, provenance and outage behavior without relying on live OSV availability. The curated component dataset and EOL metadata are also checked offline.

When adding an ecosystem:
1. Add or confirm its ecosystem identifier and version comparator.
2. Add representative OSV fixtures for affected, fixed, prerelease and malformed versions.
3. Verify alias deduplication, source timestamps and remediation selection.
4. Test a failed batch and a failed detail fetch.
5. Update this document and the repository scanner testing matrix.
