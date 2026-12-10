"""Standards and inventory parity tests for application SBOM exports."""

from __future__ import annotations

import pytest
from jsonschema import ValidationError

from backend.repository.sbom import cyclonedx, purl, spdx
from backend.repository.versions import ECOSYSTEMS
from backend.repository.sbom_validation import validate_cyclonedx, validate_spdx


def _report():
    return {
        "repository": {"name": "acme/sbom-fixture", "commit": "abc123"},
        "generated_at": "2026-12-10T10:00:00Z",
        "scan": {"status": "complete", "limitations": []},
        "dependencies": [
            {
                "ecosystem": "PyPI",
                "name": "requests",
                "version": "2.32.0",
                "purl": "pkg:pypi/requests@2.32.0",
                "scope": "runtime",
                "license_spdx": "Apache-2.0",
            },
            {
                "ecosystem": "npm",
                "name": "lodash",
                "version": "4.17.21",
                "purl": "pkg:npm/lodash@4.17.21",
                "scope": "development",
                "license": "MIT",
            },
            {
                "ecosystem": "Maven",
                "name": "org.example:unresolved",
                "version": "",
                "purl": "pkg:maven/org.example/unresolved",
                "scope": "runtime",
            },
            # The same package in a second manifest must not duplicate the BOM component.
            {
                "ecosystem": "PyPI",
                "name": "requests",
                "version": "2.32.0",
                "purl": "pkg:pypi/requests@2.32.0",
                "scope": "runtime",
                "license_spdx": "Apache-2.0",
            },
        ],
    }


def test_application_sboms_validate_against_official_versioned_schemas():
    report = _report()
    validate_cyclonedx(cyclonedx(report))
    validate_spdx(spdx(report))


@pytest.mark.parametrize("ecosystem", ECOSYSTEMS)
def test_each_supported_ecosystem_produces_schema_valid_sboms(ecosystem):
    name = "org.example:example" if ecosystem == "Maven" else "example"
    package_url = purl(ecosystem, name, "1.2.3")
    assert package_url.startswith("pkg:")
    report = {
        "repository": {"name": "acme/ecosystem-fixture"},
        "scan": {"status": "complete", "limitations": []},
        "dependencies": [{
            "ecosystem": ecosystem,
            "name": name,
            "version": "1.2.3",
            "purl": package_url,
            "scope": "runtime",
        }],
    }

    validate_cyclonedx(cyclonedx(report))
    validate_spdx(spdx(report))


def test_cyclonedx_inventory_deduplicates_packages_and_relationships():
    cdx = cyclonedx(_report())
    component_refs = {item["bom-ref"] for item in cdx["components"]}

    assert component_refs == {
        "pkg:pypi/requests@2.32.0",
        "pkg:npm/lodash@4.17.21",
        "pkg:maven/org.example/unresolved",
    }
    assert len(cdx["components"]) == 3
    assert set(cdx["dependencies"][0]["dependsOn"]) == component_refs


def test_spdx_inventory_deduplicates_packages_and_preserves_dependency_scope():
    document = spdx(_report())
    dependency_packages = [
        item for item in document["packages"] if item["SPDXID"] != "SPDXRef-Root"
    ]
    relationships = document["relationships"][1:]

    assert len(dependency_packages) == 3
    assert {item["versionInfo"] for item in dependency_packages} >= {"", "2.32.0", "4.17.21"}
    assert len(relationships) == 3
    assert any(item["relationshipType"] == "DEV_DEPENDENCY_OF" for item in relationships)


@pytest.mark.parametrize(
    ("builder", "validator", "mutate"),
    [
        (
            cyclonedx,
            validate_cyclonedx,
            lambda document: document.update({"specVersion": "9.9"}),
        ),
        (
            spdx,
            validate_spdx,
            lambda document: document.update({"spdxVersion": "SPDX-9.9"}),
        ),
    ],
)
def test_schema_validation_rejects_wrong_specification_versions(builder, validator, mutate):
    document = builder(_report())
    mutate(document)
    with pytest.raises(ValidationError):
        validator(document)


def test_partial_scan_sboms_remain_schema_valid_and_explicitly_incomplete():
    report = _report()
    report["scan"] = {
        "status": "partial",
        "limitations": [{"platform": "Maven", "reason": "Dynamic version could not be resolved"}],
    }

    cdx = cyclonedx(report)
    properties = {item["name"]: item["value"] for item in cdx["metadata"]["properties"]}
    assert properties["secguard:scan-complete"] == "false"
    assert properties["secguard:scan-limitations-count"] == "1"
    validate_cyclonedx(cdx)

    spdx_document = spdx(report)
    assert "complete: false" in spdx_document["annotations"][0]["comment"]
    validate_spdx(spdx_document)
