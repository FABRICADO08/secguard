# OSV offline fixtures

These pinned, minimal OSV-shaped records exercise package identity, affected
ranges, aliases, severity, upstream timestamps and references without making
CI depend on the live OSV service. They are test fixtures, not a replacement
for the live OSV feed.

- Fixture schema: OSV vulnerability record JSON.
- Fixture set reviewed: 2026-12-07.
- Ecosystems represented: PyPI, npm, Go, Maven, NuGet, crates.io, RubyGems, Packagist, Pub, SwiftURL and CocoaPods.
- Update deliberately when parser behavior or the pinned regression cases change.
