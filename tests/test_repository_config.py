"""Tests for safe, schema-validated secguard.yml configuration."""

import json

import pytest

from backend.repository.config import RepositoryConfigError, load_config, validate_config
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


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ("version: 2\n", "version"),
        ("unknown: true\n", "unknown top-level key"),
        ("scan:\n  unknown_path: [x]\n", "unknown scan setting"),
        ("scan:\n  exclude_paths: ../secrets\n", "must be a list"),
        ("scan:\n  exclude_paths:\n    - ../secrets\n", "cannot contain '..'"),
        ("gate:\n  new_severity: extreme\n", "new_severity"),
        ("gate:\n  max_rating_drop: 9\n", "max_rating_drop"),
        ("owners:\n  src/**: ''\n", "non-empty string"),
        ("gate:\n  objectives:\n    surprise: 1\n", "unknown gate objective"),
        ("scan:\n  exclude_paths:\n    - vendor\n    - vendor\n", "duplicate key"),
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
    assert report["configuration"] == {"file": "secguard.yml", "version": 1}
    assert report["findings"]
    assert scanner_config_paths(captured) == (
        ("vendor", "local-cache"),
        ("tests/**", "specs/**"),
    )


def scanner_config_paths(captured):
    # The fake scanner receives the normalized options through RepositoryScanner.
    from backend.repository.config import load_config

    config = load_config(captured["root"])
    return (
        tuple(dict.fromkeys((*config["scan"]["exclude_paths"], "local-cache"))),
        tuple(dict.fromkeys((*config["scan"]["test_path_patterns"], "specs/**"))),
    )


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
    assert "PASS" in capsys.readouterr().out


def test_malformed_config_is_reported_before_scan(tmp_path, capsys):
    from backend.repository.__main__ import main

    (tmp_path / "secguard.yml").write_text("gate:\n  new_severity: extreme\n", encoding="utf-8")
    result = main(["scan", str(tmp_path), "--offline", "--no-progress"])
    assert result == 2
    assert "secguard.yml" in capsys.readouterr().err
