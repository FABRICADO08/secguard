# SecGuard CLI

The CLI runs the same repository scanner and report engine used by the SecGuard service. It does not require the hosted dashboard to scan or review a local repository.

## Supported environments

- Python 3.10–3.13
- Linux, macOS and Windows (CPython)
- Git is required for repository identity and optional bounded secret-history analysis.
- Mendix model analysis accepts a dump-mpr JSON export or a directory containing project .mpr.json exports. The CLI does not require Mendix Studio Pro.

## Install and upgrade

Install from a source checkout:

    python -m pip install .
    secguard --version
    secguard --help

Upgrade after downloading a newer release wheel:

    python -m pip install --upgrade ./secguard_cli-0.1.0-py3-none-any.whl

Release artifacts are attached to GitHub releases tagged cli-v*. Each release contains a wheel, a source archive and SHA256SUMS. Verify the checksum before installation.

## Commands

Scan a repository and emit JSON, SARIF, CycloneDX and SPDX in one run:

    secguard scan . --output secguard-report.json --sarif secguard.sarif --cyclonedx sbom.cdx.json --spdx sbom.spdx.json

Scan a supported Mendix model export:

    secguard scan . --mendix-model ./exports

List discovered Mendix projects:

    secguard mendix-projects .

Compare a head report with a baseline. The command reports new, regressed, existing and resolved findings, and returns a non-zero exit code when the gate fails:

    secguard gate --report head.json --baseline base.json --new-severity high

Post inline review comments for a GitHub pull request:

    secguard review --report secguard-report.json --root .

Use --help on any command for the full option list. scan --fail-on critical (or high, medium, low, informational, none) controls the scan command's exit code. The gate command returns 1 for a failed comparison and 0 for a pass.

## Configuration precedence

The CLI has no implicit dot-env or home-directory configuration file. Explicit command-line flags override environment variables; environment variables override built-in defaults. Repository policy files are read by the scanner where documented. The repository-level secguard.yml schema is tracked separately in Phase 3 issue #209.

## Upload authentication

The CLI never prompts for or writes a token to shell history. For a non-GitHub caller, provide a scoped API token through the environment.

Linux/macOS:

    export SECGUARD_API_TOKEN='…'
    secguard scan . --upload https://your-secguard.example
    unset SECGUARD_API_TOKEN

PowerShell:

    $env:SECGUARD_API_TOKEN = '…'
    secguard scan . --upload https://your-secguard.example
    Remove-Item Env:SECGUARD_API_TOKEN

Inside a supported GitHub Actions job, the CLI automatically requests a repository-scoped OIDC token and prefers it over the compatibility API token. An OIDC rejection is not bypassed with a long-lived token. Register the exact repository and trusted workflow in SecGuard.

## Resource limits, cancellation and diagnostics

The CLI emits phase-by-phase progress messages to stderr; use --no-progress to silence them. The scanner applies bounded file, manifest, archive, dependency and history limits. Use --exclude-path and --test-path-pattern to reduce the analysis surface intentionally. --history opts into bounded git-history secret scanning; --no-history disables it. Ctrl+C cancels the local process and returns exit code 130. A cancelled scan is not uploaded as a successful report. Errors and coverage limitations are written to stderr/report metadata; the final summary is written to stdout.

Offline environments can use a checksum-verified bundle:

    secguard scan . --offline-bundle ./secguard-offline-bundle

The bundle age is checked; stale or incomplete metadata is reflected in scan coverage and PR gates fail closed by default.

## Reproducible release process

A cli-vX.Y.Z tag builds a wheel and a source archive from that exact commit, writes SHA-256 checksums, and publishes the artifacts as a GitHub Release. The release workflow is pinned to immutable GitHub Action revisions and uses the repository's fixed Python build toolchain.
