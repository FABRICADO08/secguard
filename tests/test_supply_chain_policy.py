import json
from datetime import date

from backend.repository.supply_chain import load_policy, suppression_for


def test_policy_defaults_when_file_is_missing(tmp_path):
    policy = load_policy(tmp_path)
    assert policy.new_package_days == 90
    assert policy.low_adoption_weekly_downloads == 1000
    assert policy.unmaintained_years == 2.0
    assert policy.minimum_commits_per_year == 5
    assert policy.suppressions == ()


def test_policy_accepts_bounded_thresholds_and_auditable_suppression(tmp_path):
    config = tmp_path / ".secguard"
    config.mkdir()
    (config / "supply-chain.json").write_text(json.dumps({
        "version": 1,
        "thresholds": {
            "new_package_days": 30,
            "low_adoption_weekly_downloads": 250,
            "unmaintained_years": 3,
            "minimum_commits_per_year": 2,
        },
        "suppressions": [{
            "ecosystem": "pypi",
            "package": "example-lib",
            "rules": ["REPO-SUP-002"],
            "reason": "Approved internal package; owner reviewed metadata.",
            "expires": "2027-01-01",
        }],
    }), encoding="utf-8")
    policy = load_policy(tmp_path)
    assert policy.new_package_days == 30
    assert policy.low_adoption_weekly_downloads == 250
    assert policy.unmaintained_years == 3
    assert policy.minimum_commits_per_year == 2
    suppression = suppression_for(policy, "PYPI", "Example-Lib", "REPO-SUP-002", date(2026, 12, 7))
    assert suppression is not None
    assert suppression["reason"].startswith("Approved internal")


def test_expired_or_unreasoned_suppressions_are_ignored(tmp_path):
    config = tmp_path / ".secguard"
    config.mkdir()
    (config / "supply-chain.json").write_text(json.dumps({
        "version": 1,
        "suppressions": [
            {"ecosystem": "pypi", "package": "old", "rules": ["REPO-SUP-002"],
             "reason": "Approved previously", "expires": "2026-12-01"},
            {"ecosystem": "pypi", "package": "weak", "rules": ["REPO-SUP-002"],
             "reason": "ok", "expires": "2027-01-01"},
        ],
    }), encoding="utf-8")
    policy = load_policy(tmp_path)
    assert suppression_for(policy, "pypi", "old", "REPO-SUP-002", date(2026, 12, 7)) is None
    assert suppression_for(policy, "pypi", "weak", "REPO-SUP-002", date(2026, 12, 7)) is None


def test_out_of_range_thresholds_fall_back_to_safe_defaults(tmp_path):
    config = tmp_path / ".secguard"
    config.mkdir()
    (config / "supply-chain.json").write_text(json.dumps({
        "version": 1,
        "thresholds": {"new_package_days": 999999, "minimum_commits_per_year": -1},
    }), encoding="utf-8")
    policy = load_policy(tmp_path)
    assert policy.new_package_days == 90
    assert policy.minimum_commits_per_year == 5
