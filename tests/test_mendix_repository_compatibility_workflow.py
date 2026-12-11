"""Tests for the pinned, real-repository Mendix compatibility fixtures."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _assert_repository_snapshot(item):
    assert item["repository"] == "https://github.com/FABRICADO08/Mendix-App"
    assert len(item["ref"]) == 40
    assert len(item["mpr_blob_sha"]) == 40
    assert item["mpr_path"] == "App.mpr"
    assert item["source_kind"] == "real_repository_snapshot"
    assert item["mxbuild_version"] == item["studio_pro_version"]
    assert item["provenance"].strip()
    assert item["raw_export_retention"] == "ephemeral"
    assert item["raw_export_uploaded"] is False


def _assert_supported_repository_versions(fixtures):
    by_version = {item["studio_pro_version"]: item for item in fixtures}
    assert set(by_version) == {"10.24.1.74050", "11.16.0"}
    for item in fixtures:
        _assert_repository_snapshot(item)


def test_real_mendix_repository_snapshots_are_versioned_and_pinned():
    manifest = json.loads(
        (ROOT / "tests/fixtures/mendix/manifest.json").read_text(encoding="utf-8")
    )
    fixtures = manifest["repository_fixtures"]
    assert len(fixtures) == 2
    _assert_supported_repository_versions(fixtures)

def test_real_repository_workflow_exports_with_matching_mxbuild_and_checks_parser():
    workflow = (
        ROOT / ".github/workflows/mendix-real-repository-compatibility.yml"
    ).read_text(encoding="utf-8")

    assert "FABRICADO08/Mendix-App" in workflow
    assert "FABRICADO08/Personal-Finance-Tracker-Budget-Planner" in workflow
    assert "FABRICADO08/Mendix-Tutoring-Application" in workflow
    assert "FABRICADO08/MENDIX-TEMPLATE" in workflow
    assert "FABRICADO08/soccersquard" in workflow
    assert "mendixlabs/embedded-mendix-demo-apps" in workflow
    assert "build_failed" in workflow
    assert "unsupported_version" in workflow
    assert "MPR_PATH" in workflow
    assert "mxbuild" in workflow.lower()
    assert "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" in workflow
    assert "analysis_completed" in workflow
    assert "EXPECTED_VERSION" in workflow
    assert "raw_export_retained" in workflow
    assert "modules" in workflow and "entities" in workflow
