from datetime import datetime, timezone

import pytest

from backend.repository.license_policy import (
    evaluate_dependency,
    load_repository_policy,
    evaluate_dependencies,
    validate_policy,
)
from backend.repository import licenses


TODAY = datetime(2026, 12, 7, tzinfo=timezone.utc)


def _dependency(name="demo", license_value="MIT", ecosystem="npm"):
    return {
        "name": name,
        "ecosystem": ecosystem,
        "version": "1.0.0",
        "license": license_value,
        "scope": "runtime",
        "direct": False,
        "manifest": "package-lock.json",
    }


def _policy(rules=(), exceptions=(), default="allow"):
    return {
        "version": 1,
        "default": default,
        "rules": list(rules),
        "exceptions": list(exceptions),
    }


def _rule(scope, target, outcome, **selectors):
    return {
        "id": f"{scope}-{target}-{outcome}",
        "scope": scope,
        "target": target,
        "outcome": outcome,
        "reason": "Reviewed legal obligations for this dependency.",
        **selectors,
    }


def test_spdx_ids_and_expressions_are_normalised():
    policy = _policy([_rule("portfolio", "*", "deny", license_ids=["GPL-3.0"] )])
    result = evaluate_dependency(
        _dependency(license_value="GPL-3.0-only"),
        [policy],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert result["outcome"] == "deny"
    assert result["normalized_options"] == ["GPL-3.0-only"]


def test_expression_matches_any_copyleft_option():
    policy = _policy([_rule("portfolio", "*", "deny", categories=["strong-copyleft"])])
    result = evaluate_dependency(
        _dependency(license_value="MIT AND GPL-3.0-only"),
        [policy],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert result["outcome"] == "deny"


def test_more_specific_repository_rule_overrides_portfolio_rule():
    policy = _policy([
        _rule("portfolio", "*", "deny", categories=["weak-copyleft"]),
        _rule("repository", "acme/demo", "allow", categories=["weak-copyleft"]),
    ])
    result = evaluate_dependency(
        _dependency(license_value="MPL-2.0"),
        [policy],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert result["outcome"] == "allow"


def test_unknown_licence_requires_review_even_when_default_allows():
    result = evaluate_dependency(
        _dependency(license_value="Custom Internal Licence"),
        [_policy(default="allow")],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert result["outcome"] == "review"
    assert result["status"] == "review_required"


def test_time_bound_exception_requires_owner_reason_and_expiry():
    exception = {
        "scope": "package",
        "target": "npm:demo",
        "ecosystem": "npm",
        "package": "demo",
        "license_id": "GPL-3.0-only",
        "reason": "Approved for a temporary migration with legal review.",
        "owner": "platform-security",
        "expires": "2027-01-01",
    }
    policy = _policy([_rule("portfolio", "*", "deny", categories=["strong-copyleft"])], [exception])
    result = evaluate_dependency(
        _dependency(license_value="GPL-3.0-only"),
        [policy],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert result["outcome"] == "exception"
    assert result["exception"]["owner"] == "platform-security"


def test_expired_exception_does_not_override_deny():
    exception = {
        "scope": "package", "target": "npm:demo", "ecosystem": "npm", "package": "demo",
        "license_id": "", "reason": "Temporary exception expired and must not apply.",
        "owner": "platform-security", "expires": "2026-12-01",
    }
    policy = _policy([_rule("portfolio", "*", "deny", categories=["strong-copyleft"])], [exception])
    result = evaluate_dependency(
        _dependency(license_value="GPL-3.0-only"),
        [policy],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert result["outcome"] == "deny"


def test_validation_rejects_unreasoned_or_unowned_exceptions():
    document = _policy(exceptions=[{
        "scope": "package", "target": "npm:demo", "ecosystem": "npm", "package": "demo",
        "reason": "ok", "owner": "", "expires": "2027-01-01",
    }])
    validated, error = validate_policy(document)
    assert validated is None and "owner" in error


def test_direct_and_transitive_dependencies_are_both_evaluated():
    policy = _policy([_rule("portfolio", "*", "deny", categories=["strong-copyleft"])])
    dependencies = [
        _dependency("direct-lib", "GPL-3.0-only"),
        {**_dependency("transitive-lib", "GPL-3.0-only"), "direct": False, "scope": "transitive"},
    ]
    evaluated, findings = evaluate_dependencies(
        dependencies, [policy],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert [item["license_policy"]["outcome"] for item in evaluated] == ["deny", "deny"]
    assert len(findings) == 2


def test_custom_unknown_licence_is_preserved_as_raw_evidence():
    result = evaluate_dependency(
        _dependency(license_value="Example Custom Licence v2"),
        [],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert result["raw_expression"] == "Example Custom Licence v2"
    assert result["category"] == licenses.UNKNOWN


def test_permissive_spdx_or_option_satisfies_policy_without_forcing_copyleft():
    policy = _policy([_rule("portfolio", "*", "deny", categories=["strong-copyleft"])])
    result = evaluate_dependency(
        _dependency(license_value="MIT OR GPL-3.0-only"),
        [policy],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert result["outcome"] == "allow"


def test_policy_rejects_unknown_category_selectors():
    document = _policy([_rule("portfolio", "*", "deny", categories=["permissivee"])])
    validated, error = validate_policy(document)
    assert validated is None
    assert "valid selectors" in error


def test_broad_exception_cannot_override_a_more_specific_deny_rule():
    exception = {
        "scope": "portfolio", "target": "*", "ecosystem": "npm", "package": "demo",
        "license_id": "GPL-3.0-only",
        "reason": "Temporary portfolio exception for migration.",
        "owner": "portfolio-legal", "expires": "2027-01-01",
    }
    package_rule = _rule("package", "npm:demo", "deny", categories=["strong-copyleft"])
    result = evaluate_dependency(
        _dependency(license_value="GPL-3.0-only"),
        [_policy([package_rule], [exception])],
        {"portfolio": "portfolio", "repository": "acme/demo"},
        TODAY,
    )
    assert result["outcome"] == "deny"


def test_system_scope_matches_application_id_and_overrides_portfolio_default():
    policy = _policy([
        _rule("portfolio", "*", "deny", categories=["permissive"]),
        _rule("system", "app-42", "allow", categories=["permissive"]),
    ])
    result = evaluate_dependency(
        _dependency(license_value="MIT"),
        [policy],
        {"portfolio": "portfolio", "system_id": "app-42", "system_name": "Customer Portal", "repository": "acme/demo"},
        TODAY,
    )
    assert result["outcome"] == "allow"


def test_restrictive_licence_defaults_to_review_until_explicitly_allowed():
    context = {"portfolio": "portfolio", "repository": "acme/demo"}
    review = evaluate_dependency(_dependency(license_value="MPL-2.0"), [], context, TODAY)
    allow_policy = _policy([
        _rule("repository", "acme/demo", "allow", categories=["weak-copyleft"]),
    ])
    allowed = evaluate_dependency(_dependency(license_value="MPL-2.0"), [allow_policy], context, TODAY)
    assert review["outcome"] == "review"
    assert allowed["outcome"] == "allow"


def test_invalid_repository_policy_fails_closed(tmp_path):
    policy_dir = tmp_path / ".secguard"
    policy_dir.mkdir()
    (policy_dir / "license-policy.json").write_text("{invalid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Cannot read licence policy"):
        load_repository_policy(tmp_path)
