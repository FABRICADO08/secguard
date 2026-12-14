# Repository configuration

SecGuard reads an optional `secguard.yml` from the repository root. The same file is consumed by the local scanner and by the GitHub Action because the Action runs the scanner from the checked-out repository. If the file is absent, SecGuard uses the documented defaults.

## Example

```yaml
version: 1

scan:
  exclude_paths:
    - vendor
    - generated
    - node_modules
  test_path_patterns:
    - tests/**
    - "**/*.spec.ts"

# Map repository-relative path globs to a team or owner label.
owners:
  "src/**": Platform Engineering
  "infra/**": Cloud Operations

gate:
  new_severity: high
  max_rating_drop: 0.2
  fail_on_license_violations: false
  objectives:
    max_critical: 0
    max_high: 5
    min_maintainability: 3.5
    min_health: 70
```

## Settings

- `scan.exclude_paths`: repository-relative directory paths excluded from dependency, source-security, maintainability and unsupported-manifest inventory. Use directory paths rather than globs. Excludes apply to dependency, current source-security, maintainability, unsupported-manifest and Mendix project discovery; they do not disable Git-history secret scanning.
- `scan.test_path_patterns`: repository-relative glob patterns excluded from maintainability hotspot calculations.
- `owners`: path glob to a short owner/team label. Matching findings receive an `owner` field in the report; the first matching mapping entry wins.
- `gate.new_severity`: minimum severity for new-finding failures (`none`, `informational`, `low`, `medium`, `high`, or `critical`).
- `gate.max_rating_drop`: permitted maintainability drop, from 0 to 5 stars.
- `gate.fail_on_license_violations`: opt in to failing on newly introduced dependency licence violations.
- `gate.objectives`: optional `max_critical`, `max_high`, `min_maintainability`, and `min_health` targets. `max_critical` defaults to `0` to preserve the built-in critical-finding objective; set it to `null` to disable that objective.

Command-line options override the matching gate settings. Use `secguard gate --root . --report head.json --baseline base.json` for a local evaluation. The GitHub Action evaluates pull requests with the target branch's validated policy (`--policy-source baseline`), so a pull request cannot weaken its own gate by editing `secguard.yml`; policy changes take effect after merge.

## Validation and safety

The configuration version is currently `1`. The editor-facing JSON Schema is available at [`docs/schemas/secguard.schema.json`](schemas/secguard.schema.json). Unknown keys, invalid types, unsupported severities, unsafe paths, duplicate YAML keys and out-of-range thresholds fail the scan with a `secguard.yml:line` diagnostic. Paths must be relative to the repository root and cannot contain `..`.

The parser supports the mapping, list and scalar YAML forms shown above. It intentionally rejects YAML tags, anchors, aliases, block scalars and arbitrary object construction. This restricted format avoids executing or constructing objects from repository-controlled configuration.
