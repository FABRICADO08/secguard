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


## Application SBOMs and scan completeness

Repository scans expose application SBOMs through the authenticated application API and the local CLI in CycloneDX 1.5 JSON and SPDX 2.3 JSON. Components are derived from the scanner's resolved dependency inventory; package URLs, versions, licence declarations and dependency relationships are included where known. Vulnerability intelligence is represented in CycloneDX vulnerability entries. SPDX 2.3 currently carries component and relationship inventory; it does not claim full VEX support.

Application SBOMs preserve scan completeness:
- CycloneDX metadata properties include `secguard:scan-status`, `secguard:scan-complete` and `secguard:scan-limitations-count`.
- SPDX 2.3 annotations carry the same status, completeness and limitation count.
- Partial, failed-to-establish or unknown scan provenance is never labelled complete. Consumers must not interpret a partial SBOM as a complete component inventory.
- The SBOM contains only components discovered by the scan; unresolved dependency versions and unsupported manifests remain scan limitations rather than being silently invented.

## VEX interoperability decision

SecGuard will use **OpenVEX** as the initial VEX interchange format for future vulnerability exploitability statements. This is a format decision and implementation direction, not a claim that VEX documents are generated today. The initial implementation plan is to link statements to stable package URLs and advisory identifiers, record status, justification, timestamp and source provenance, and export signed or integrity-protected documents only after the finding identity and evidence contract is stable. CycloneDX VEX interoperability can be evaluated as a subsequent adapter rather than maintaining two independent VEX data models.

## Application SBOM schema validation

Application export schemas are vendored so validation is deterministic and works without network access:
- CycloneDX 1.5 JSON: `schemas/cyclonedx/bom-1.5.schema.json`, with its referenced SPDX and JSF schemas alongside it.
- SPDX 2.3 JSON: `schemas/spdx/spdx-2.3.schema.json`.

These are the official JSON schemas from the CycloneDX specification repository and the SPDX 2.3 specification tag. The test suite validates generated CycloneDX and SPDX documents with Draft 7 JSON Schema validation and verifies that deliberately incorrect specification versions are rejected. The `jsonschema` validator is pinned in `requirements-dev.in`; schema validation does not download schemas at runtime.

CycloneDX components are deduplicated by stable `bom-ref`, so a dependency repeated in multiple manifests appears once in the component inventory and root dependency list. SPDX packages are likewise deduplicated by SPDX identifier. Unknown dependency versions remain empty/omitted rather than being guessed, while scan completeness metadata remains authoritative.
