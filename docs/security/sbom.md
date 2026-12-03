# SecGuard software bill of materials

## CI output

The CI `sbom` job creates a CycloneDX 1.6 JSON SBOM from the resolved production Python runtime environment, not just the direct requirements file. It installs `requirements.txt` into a clean virtual environment, freezes the resolved package set, converts that set with the pinned CycloneDX generator and validates that the BOM includes SecGuard's core runtime packages.

The generated file is published as the `secguard-runtime-sbom` artifact on the GitHub Actions run with a 90-day artifact retention period. Download it from the successful CI run's **Artifacts** section. It contains package names, versions, package URLs and dependency relationships where available; it does not contain source code or secret values.

## Reproduction

From a Python 3.12 environment, install the pinned SBOM generator first, then resolve the runtime dependencies:

~~~bash
python -m pip install cyclonedx-bom==8.0.1
python -m venv .sbom-runtime
.sbom-runtime/bin/python -m pip install --require-hashes -r requirements.txt
.sbom-runtime/bin/python -m pip freeze > resolved-runtime.txt
cyclonedx-py requirements resolved-runtime.txt \
  --sv 1.6 --of JSON --output-reproducible \
  --output-file secguard-runtime.cdx.json
~~~

Review the generated package list after dependency changes. The SBOM is a point-in-time inventory; it does not prove that a component is safe or that all vulnerabilities are known. Pair it with Dependabot/GitHub advisory review and the repository scanner.

The current artifact covers Python runtime dependencies. Add separate components and BOM evidence when SecGuard introduces additional build systems or deployable services.


## Release-linked SBOM

The `Release SBOM` workflow runs when a GitHub release is published. It also runs on pushes to `main` to backfill the latest release and supports a manual run for a selected tag. It always checks out the exact release tag before resolving dependencies; the main-branch commit is never substituted for the release source. A legacy release without `requirements.lock` and `requirements-dev.lock` is explicitly skipped during backfill (and fails if manually selected or newly published), because resolving broad version ranges now would not prove which dependencies were shipped. The existing `v1.0.0` release predates hash-locked files; the first new release cut from the locked main branch is the first release eligible for a reproducible SBOM asset. It checks out the exact release tag, installs the hash-locked production dependency set, creates a CycloneDX 1.6 JSON BOM, validates the required runtime components and embeds both the release tag and source commit in BOM metadata. The workflow uploads the JSON as a release asset named `secguard-release.cdx.json` and also retains a 90-day Actions artifact. The release asset remains available with the release metadata until the release asset is removed under the repository's release-retention policy.
