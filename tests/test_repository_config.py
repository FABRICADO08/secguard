"""Tests for safe, schema-validated secguard.yml configuration."""

import json
from pathlib import Path

import pytest

from backend.repository.config import RepositoryConfigError, load_config
from backend.repository import scanner


def test_loads_scan_excludes_test_patterns_owners_and_gate_policy(tmp_path):
    (tmp_path / "secguard.yml").write_text(
        """version: 1
scan:
  exclude_paths:
    - vendor
    - generated
  test_path_patterns:
    - tests/**
owners:
  "src/**": Platform Engineering
  "infra/**": Cloud Operations
gate:
  new_severity: critical
  max_rating_drop: 0.5
  fail_on_license_violations: true
  objectives:
    max_critical: 0
    min_health: 80
""",
        encoding="utf-8",
    )

    config = load_config(tmp_path)

    assert config["scan"]["exclude_paths"] == ("vendor", "generated")
    assert config["scan"]["test_path_patterns"] == ("tests/**",)
    assert config["owners"] == {
        "src/**": "Platform Engineering",
        "infra/**": "Cloud Operations",
    }
    assert config["gate"] == {
        "new_severity": "critical",
        "max_rating_drop": 0.5,
        "fail_on_license_violations": True,
        "objectives": {"max_critical": 0, "min_health": 80.0},
    }


def test_missing_config_uses_documented_defaults(tmp_path):
    config = load_config(tmp_path)
    assert config["scan"] == {"exclude_paths": (), "test_path_patterns": ()}
    assert config["owners"] == {}
    assert config["gate"]["new_severity"] == "high"
    assert config["gate"]["objectives"] == {"max_critical": 0}


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ("version: 2\n", "version"),
        ("unknown: true\n", "unknown top-level key"),
        ("scan:\n  unknown_path: true\n", "unknown scan setting"),
        ("scan:\n  exclude_paths: ../secrets\n", "must be a list"),
        ("scan:\n  exclude_paths:\n    - ../secrets\n", "cannot contain '..'"),
        ("gate:\n  new_severity: extreme\n", "new_severity"),
        ("gate:\n  max_rating_drop: 9\n", "max_rating_drop"),
        ("owners:\n  \"src/**\": ''\n", "non-empty string"),
        ("gate:\n  objectives:\n    surprise: 1\n", "unknown gate objective"),
        ("version: 1\nversion: 1\n", "duplicate key"),
    ],
)
def test_invalid_configuration_has_actionable_errors(tmp_path, document, message):
    (tmp_path / "secguard.yml").write_text(document, encoding="utf-8")
    with pytest.raises(RepositoryConfigError, match=message):
        load_config(tmp_path)


def test_scan_applies_config_paths_and_assigns_owners(tmp_path, monkeypatch):
    (tmp_path / "secguard.yml").write_text(
        """scan:
  exclude_paths:
    - vendor
  test_path_patterns:
    - tests/**
owners:
  "src/**": Platform
""",
        encoding="utf-8",
    )
    captured = {}

    class FakeScanner:
        def __init__(self, root, **options):
            captured["root"] = root
            captured["options"] = options

        def run(self, repository):
            captured["exclude_paths"] = self.exclude_paths
            captured["test_path_patterns"] = self.test_path_patterns
            return {
                "findings": [
                    {"location": "src/api.py:12"},
                    {"location": "tests/test_api.py:8"},
                ]
            }

    monkeypatch.setattr(scanner, "RepositoryScanner", FakeScanner)
    report = scanner.scan_repository(
        tmp_path,
        {"name": "acme/demo"},
        exclude_paths=("local-cache",),
        test_path_patterns=("specs/**",),
    )

    assert captured["root"] == tmp_path.resolve()
    assert report["findings"][0]["owner"] == "Platform"
    assert "owner" not in report["findings"][1]
    assert report["configuration"]["file"] == "secguard.yml"
    assert report["configuration"]["version"] == 1
    assert report["configuration"]["gate"]["new_severity"] == "high"
    assert report["findings"]
    assert captured["exclude_paths"] == ("vendor", "local-cache")
    assert captured["test_path_patterns"] == ("tests/**", "specs/**")


def test_gate_command_uses_repository_policy(tmp_path, capsys):
    from backend.repository.__main__ import main

    (tmp_path / "secguard.yml").write_text(
        """gate:
  new_severity: critical
  max_rating_drop: 0
""",
        encoding="utf-8",
    )
    base = {
        "findings": [],
        "summary": {"severity_counts": {}},
        "maintainability": {"rating": 4.0},
        "health": {"overall": {"score": 80}},
    }
    head = {
        **base,
        "findings": [{"rule_id": "REPO-SEC-001", "location": "app.py:1", "severity": "high", "title": "High issue"}],
        "summary": {"severity_counts": {"high": 1}},
    }
    (tmp_path / "base.json").write_text(json.dumps(base), encoding="utf-8")
    (tmp_path / "head.json").write_text(json.dumps(head), encoding="utf-8")

    result = main([
        "gate", "--root", str(tmp_path),
        "--report", str(tmp_path / "head.json"),
        "--baseline", str(tmp_path / "base.json"),
    ])

    assert result == 0
    assert "Passed:" in capsys.readouterr().out


def test_malformed_config_is_reported_before_scan(tmp_path, capsys):
    from backend.repository.__main__ import main

    (tmp_path / "secguard.yml").write_text("gate:\n  new_severity: extreme\n", encoding="utf-8")
    result = main(["scan", str(tmp_path), "--offline", "--no-progress"])
    assert result == 2
    assert "secguard.yml" in capsys.readouterr().err


def test_pull_request_gate_uses_target_branch_policy_not_untrusted_working_tree(tmp_path, capsys):
    from backend.repository.__main__ import main

    (tmp_path / "secguard.yml").write_text("gate:\n  new_severity: high\n", encoding="utf-8")
    base = {
        "findings": [],
        "summary": {"severity_counts": {}},
        "maintainability": {"rating": 4.0},
        "health": {"overall": {"score": 80}},
        "configuration": {
            "version": 1,
            "gate": {
                "new_severity": "critical",
                "max_rating_drop": 0.2,
                "fail_on_license_violations": False,
                "objectives": {},
            },
        },
    }
    head = {
        "findings": [{"rule_id": "REPO-SEC-001", "location": "app.py:1", "severity": "high", "title": "High issue"}],
        "summary": {"severity_counts": {"high": 1}},
        "maintainability": {"rating": 4.0},
        "health": {"overall": {"score": 80}},
    }
    (tmp_path / "base.json").write_text(json.dumps(base), encoding="utf-8")
    (tmp_path / "head.json").write_text(json.dumps(head), encoding="utf-8")

    result = main([
        "gate", "--root", str(tmp_path), "--policy-source", "baseline",
        "--report", str(tmp_path / "head.json"),
        "--baseline", str(tmp_path / "base.json"),
    ])

    assert result == 0
    assert "Passed:" in capsys.readouterr().out


def test_pull_request_gate_fails_closed_without_validated_baseline_policy(tmp_path, capsys):
    from backend.repository.__main__ import main

    base = {"findings": [], "summary": {"severity_counts": {}}}
    head = {"findings": [], "summary": {"severity_counts": {}}}
    (tmp_path / "base.json").write_text(json.dumps(base), encoding="utf-8")
    (tmp_path / "head.json").write_text(json.dumps(head), encoding="utf-8")

    result = main([
        "gate", "--root", str(tmp_path), "--policy-source", "baseline",
        "--report", str(tmp_path / "head.json"),
        "--baseline", str(tmp_path / "base.json"),
    ])

    assert result == 2
    assert "no validated secguard.yml policy" in capsys.readouterr().err


def test_action_gate_uses_base_policy_and_leaves_config_values_unset_by_default():
    action = (Path(__file__).resolve().parents[1] / "action.yml").read_text(encoding="utf-8")
    gate = action[action.index("- name: Pull-request gate"):action.index("- name: Apply fail-on threshold")]
    assert "--policy-source baseline" in gate
    assert 'default: ""' in action[action.index("gate-new-severity:"):action.index("gate-max-rating-drop:")]
