import json

from scripts.validate_gate_reports import main, validate_report


def report(commit="a" * 40, status="completed", coverage_status="completed", limitations=None):
    coverage = {
        "unresolved_dependencies": 0,
        "mendix_projects_incomplete": 0,
        "unsupported_manifests": 0,
        "advisory_coverage_complete": True,
    }
    if coverage_status != "completed":
        coverage["unresolved_dependencies"] = 1
    return {
        "scan": {
            "status": status,
            "coverage": coverage,
            "limitations": limitations or [],
            "provenance": {"commit": commit},
        }
    }


def test_complete_report_must_match_exact_commit():
    assert validate_report(report(), "Head", "a" * 40) == []
    assert "expected" in validate_report(report(), "Head", "b" * 40)[0]


def test_partial_and_unsupported_scans_fail_closed():
    assert any("partial" in item for item in validate_report(report(status="partial"), "Head", "a" * 40))
    assert any("unresolved dependencies" in item for item in validate_report(report(coverage_status="partial"), "Base", "a" * 40))
    assert any("unsupported" in item for item in validate_report(report(status="unsupported"), "Base", "a" * 40))


def test_missing_provenance_and_limitations_fail_closed():
    value = report()
    value["scan"]["provenance"] = {}
    assert any("does not identify" in item for item in validate_report(value, "Head", "a" * 40))
    value = report(limitations=[{"reason": "skipped source"}])
    assert any("limitation" in item for item in validate_report(value, "Head", "a" * 40))


def test_missing_or_invalid_report_fails_closed(tmp_path):
    head = tmp_path / "head.json"
    base = tmp_path / "base.json"
    head.write_text(json.dumps(report()), encoding="utf-8")
    assert main(["--head", str(head), "--base", str(base), "--head-commit", "a" * 40, "--base-commit", "a" * 40]) == 1
    base.write_text("[]", encoding="utf-8")
    assert main(["--head", str(head), "--base", str(base), "--head-commit", "a" * 40, "--base-commit", "a" * 40]) == 1


def test_valid_pair_passes(tmp_path):
    head, base = tmp_path / "head.json", tmp_path / "base.json"
    head.write_text(json.dumps(report("a" * 40)), encoding="utf-8")
    base.write_text(json.dumps(report("b" * 40)), encoding="utf-8")
    assert main(["--head", str(head), "--base", str(base), "--head-commit", "a" * 40, "--base-commit", "b" * 40]) == 0



def test_missing_baseline_can_only_be_skipped_with_explicit_warn_policy(tmp_path):
    head = tmp_path / "head.json"
    head.write_text(json.dumps(report()), encoding="utf-8")
    common = ["--head", str(head), "--base", str(tmp_path / "missing.json"),
              "--head-commit", "a" * 40, "--base-commit", "b" * 40]
    assert main(common) == 1
    assert main([*common, "--policy", "warn"]) == 2
