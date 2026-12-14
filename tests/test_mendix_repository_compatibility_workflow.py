"""Tests for the pinned, real-repository Mendix compatibility fixtures."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _assert_repository_snapshot(item):
    assert item["repository"].startswith("https://github.com/")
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
    assert set(by_version) == {"10.0.0.9976", "10.24.1.74050", "11.16.0"}
    for item in fixtures:
        _assert_repository_snapshot(item)


def test_real_mendix_repository_snapshots_are_versioned_and_pinned():
    manifest = json.loads(
        (ROOT / "tests/fixtures/mendix/manifest.json").read_text(encoding="utf-8")
    )
    fixtures = manifest["repository_fixtures"]
    assert len(fixtures) == 3
    _assert_supported_repository_versions(fixtures)

def _assert_real_repository_sources(workflow):
    repositories = (
        "FABRICADO08/Mendix-App",
        "FABRICADO08/Personal-Finance-Tracker-Budget-Planner",
        "FABRICADO08/Mendix-Tutoring-Application",
        "FABRICADO08/MENDIX-TEMPLATE",
        "FABRICADO08/soccersquard",
        "mendixlabs/embedded-mendix-demo-apps",
        "bhataparnak/MendixApp",
        "CristinaAriton/spendflow-mendix",
        "mxlint/mxlint-cli",
        "mendixlabs/mxcli",
    )
    for repository in repositories:
        assert repository in workflow


def _assert_export_workflow_contract(workflow):
    required = (
        "build_failed",
        "unsupported_version",
        "MPR_PATH",
        "MPR_GIT_PATH",
        "sparse-checkout",
        "generate_nanoflows",
        "expect_nanoflows",
        "CREATE NANOFLOW",
        "mxbuild",
        "analysis_completed",
        "EXPECTED_VERSION",
        "raw_export_retained",
        "modules",
        "entities",
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    )
    for token in required:
        assert token in workflow


def test_real_repository_workflow_exports_with_matching_mxbuild_and_checks_parser():
    workflow = (
        ROOT / ".github/workflows/mendix-real-repository-compatibility.yml"
    ).read_text(encoding="utf-8")
    _assert_real_repository_sources(workflow)
    _assert_export_workflow_contract(workflow)
