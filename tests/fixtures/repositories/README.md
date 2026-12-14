# Repository scan fixtures

These small, deterministic fixtures model common repository layouts and package-manager manifests.
They contain no customer code and require no network access. Tests inject deterministic registry and
OSV responses, then exercise the same repository scan/report/SARIF/SBOM pipeline used by the action.
