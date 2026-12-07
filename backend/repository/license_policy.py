"""Policy evaluation for dependency licence obligations.

Policy documents are JSON and may be stored at repository, system or
portfolio scope. Repository files are reviewed in Git; platform policy
updates retain an append-only change record in portfolio settings.
"""
from __future__ import annotations

import hashlib
import json
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from backend.repository import licenses
from backend.repository.findings import make_finding


SCOPES = ("portfolio", "system", "repository", "package")
OUTCOMES = ("allow", "deny", "review")
SCOPE_PRIORITY = {"portfolio": 0, "system": 1, "repository": 2, "package": 3}
MAX_RULES = 200
MAX_EXCEPTIONS = 200
DEFAULT_POLICY = {"version": 1, "default": "allow", "rules": [], "exceptions": []}


def _string_list(value: Any) -> list[str] | None:
    if not isinstance(value, list):
        return None
    if any(not isinstance(item, str) or not item.strip() for item in value):
        return None
    return [item.strip() for item in value]


def _rule_header(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, dict):
        return None
    header = {
        "id": str(raw.get("id") or "").strip(),
        "scope": str(raw.get("scope") or "").strip().lower(),
        "target": str(raw.get("target") or "").strip(),
        "outcome": str(raw.get("outcome") or "").strip().lower(),
        "reason": str(raw.get("reason") or "").strip(),
    }
    valid = (
        bool(header["id"]),
        header["scope"] in SCOPES,
        bool(header["target"]),
        header["outcome"] in OUTCOMES,
        len(header["reason"]) >= 10,
    )
    return header if all(valid) else None


def _rule_selectors(raw: dict[str, Any]) -> dict[str, list[str]] | None:
    fields = ("categories", "license_ids", "ecosystems", "packages")
    selectors = {field: _string_list(raw.get(field, [])) for field in fields}
    if any(values is None for values in selectors.values()):
        return None
    valid_categories = set(licenses.CATEGORIES.values()) | {licenses.UNKNOWN}
    if any(category not in valid_categories for category in selectors["categories"]):
        return None
    if not any(selectors.values()) and raw.get("all") is not True:
        return None
    selectors["license_ids"] = [licenses.normalize(item) for item in selectors["license_ids"]]
    return selectors


def _clean_rule(raw: Any) -> dict[str, Any] | None:
    header = _rule_header(raw)
    if header is None:
        return None
    selectors = _rule_selectors(raw)
    return {**header, **selectors} if selectors is not None else None


def _valid_expiry(value: str) -> bool:
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _exception_fields(raw: dict[str, Any]) -> dict[str, str]:
    return {
        "scope": str(raw.get("scope") or "").strip().lower(),
        "target": str(raw.get("target") or "").strip(),
        "ecosystem": str(raw.get("ecosystem") or "").strip().lower(),
        "package": str(raw.get("package") or "").strip(),
        "license_id": licenses.normalize(str(raw.get("license_id") or "").strip()),
        "reason": str(raw.get("reason") or "").strip(),
        "owner": str(raw.get("owner") or "").strip(),
        "expires": str(raw.get("expires") or "").strip(),
    }


def _valid_exception_fields(fields: dict[str, str]) -> bool:
    required = (
        fields["scope"] in SCOPES,
        bool(fields["target"]),
        bool(fields["ecosystem"]),
        bool(fields["package"]),
        len(fields["reason"]) >= 10,
        bool(fields["owner"]),
        _valid_expiry(fields["expires"]),
    )
    return all(required)


def _clean_exception(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, dict):
        return None
    fields = _exception_fields(raw)
    return fields if _valid_exception_fields(fields) else None


def _policy_header(document: Any) -> tuple[str | None, str]:
    if not isinstance(document, dict) or document.get("version") != 1:
        return None, "Policy must be a version 1 JSON object."
    default = str(document.get("default") or "allow").lower()
    if default not in OUTCOMES:
        return None, "Default outcome must be allow, deny or review."
    return default, ""


def _clean_rules(raw_rules: Any) -> tuple[list[dict[str, Any]] | None, str]:
    if not isinstance(raw_rules, list) or len(raw_rules) > MAX_RULES:
        return None, f"Policy may contain at most {MAX_RULES} rules."
    rules = [_clean_rule(item) for item in raw_rules]
    if any(rule is None for rule in rules):
        return None, "Every rule needs a unique ID, scope, target, outcome, rationale and valid selectors."
    if len({rule["id"] for rule in rules}) != len(rules):
        return None, "Rule IDs must be unique."
    return rules, ""


def _clean_exceptions(raw_exceptions: Any) -> tuple[list[dict[str, str]] | None, str]:
    if not isinstance(raw_exceptions, list) or len(raw_exceptions) > MAX_EXCEPTIONS:
        return None, f"Policy may contain at most {MAX_EXCEPTIONS} exceptions."
    exceptions = [_clean_exception(item) for item in raw_exceptions]
    if any(exception is None for exception in exceptions):
        return None, "Every exception needs a scope, target, ecosystem, package, owner, rationale and ISO expiry date."
    return exceptions, ""


def validate_policy(document: Any) -> tuple[dict[str, Any] | None, str]:
    default, error = _policy_header(document)
    if error:
        return None, error
    rules, error = _clean_rules(document.get("rules", []))
    if error:
        return None, error
    exceptions, error = _clean_exceptions(document.get("exceptions", []))
    if error:
        return None, error
    return {"version": 1, "default": default, "rules": rules, "exceptions": exceptions}, ""


def load_repository_policy(root: Path) -> dict[str, Any]:
    path = Path(root) / ".secguard" / "license-policy.json"
    if not path.exists():
        return dict(DEFAULT_POLICY)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError(f"Cannot read licence policy at {path}: {error}") from error
    policy, error = validate_policy(raw)
    if policy is None:
        raise ValueError(f"Invalid licence policy at {path}: {error}")
    return policy


def policy_digest(policy: dict[str, Any]) -> str:
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _scope_target_matches(scope: str, target: str, context: dict[str, str], dependency: dict[str, Any]) -> bool:
    if target == "*":
        return True
    if scope == "portfolio":
        return target == context.get("portfolio", "portfolio")
    if scope == "system":
        return target in {context.get("system_id", ""), context.get("system_name", "")}
    if scope == "repository":
        return target.casefold() == context.get("repository", "").casefold()
    package_key = f"{dependency.get('ecosystem', '')}:{dependency.get('name', '')}"
    package_targets = {package_key.casefold(), str(dependency.get("name") or "").casefold()}
    return target.casefold() in package_targets


def _category_selector_matches(rule: dict[str, Any], verdict) -> bool:
    categories = rule.get("categories", [])
    return not categories or verdict.category in categories


def _license_id_selector_matches(rule: dict[str, Any], dependency: dict[str, Any], verdict) -> bool:
    license_ids = rule.get("license_ids", [])
    if not license_ids:
        return True
    allowed_ids = {licenses.normalize(item) for item in license_ids}
    expression = str(dependency.get("license_expression") or dependency.get("license") or "").upper()
    if " OR " in expression:
        return set(verdict.options).issubset(allowed_ids)
    return bool(set(verdict.options).intersection(allowed_ids))


def _ecosystem_selector_matches(rule: dict[str, Any], dependency: dict[str, Any]) -> bool:
    allowed = {item.lower() for item in rule.get("ecosystems", [])}
    return not allowed or str(dependency.get("ecosystem") or "").lower() in allowed


def _package_selector_matches(rule: dict[str, Any], dependency: dict[str, Any]) -> bool:
    allowed = {item.casefold() for item in rule.get("packages", [])}
    return not allowed or str(dependency.get("name") or "").casefold() in allowed


def _rule_matches(rule: dict[str, Any], dependency: dict[str, Any], verdict, context: dict[str, str]) -> bool:
    return all((
        _scope_target_matches(rule["scope"], rule["target"], context, dependency),
        _category_selector_matches(rule, verdict),
        _license_id_selector_matches(rule, dependency, verdict),
        _ecosystem_selector_matches(rule, dependency),
        _package_selector_matches(rule, dependency),
    ))


def _active_exception(exception: dict[str, str], dependency: dict[str, Any], verdict, context: dict[str, str], today: date) -> bool:
    if date.fromisoformat(exception["expires"]) < today:
        return False
    if exception["ecosystem"] != str(dependency.get("ecosystem") or "").lower():
        return False
    if exception["package"].casefold() != str(dependency.get("name") or "").casefold():
        return False
    if exception["license_id"] and (
        len(verdict.options) != 1 or exception["license_id"] != verdict.options[0]
    ):
        return False
    return _scope_target_matches(exception["scope"], exception["target"], context, dependency)


def _policy_defaults(policies: list[dict[str, Any]]) -> str:
    defaults = [policy.get("default", "allow") for policy in policies]
    priority = {"allow": 0, "review": 1, "deny": 2}
    return max(defaults or ["allow"], key=priority.get)


def _collect_policy_matches(policies, dependency, verdict, context, today):
    matches = []
    exceptions = []
    for policy in policies:
        matches.extend(rule for rule in policy.get("rules", []) if _rule_matches(rule, dependency, verdict, context))
        exceptions.extend(
            item for item in policy.get("exceptions", [])
            if _active_exception(item, dependency, verdict, context, today)
        )
    return matches, exceptions


def _selected_exception(exceptions, matches):
    exception = max(exceptions, key=lambda item: SCOPE_PRIORITY[item["scope"]], default=None)
    rule_priority = max((SCOPE_PRIORITY[rule["scope"]] for rule in matches), default=-1)
    exception_priority = SCOPE_PRIORITY[exception["scope"]] if exception else -1
    return exception if exception and exception_priority >= rule_priority else None


def _exception_result(exception, expression, verdict, observed_at):
    return {
        "outcome": "exception", "status": "compliant_with_exception",
        "rule_ids": [], "reason": exception["reason"], "exception": exception,
        "observed_at": observed_at.isoformat(), "raw_expression": expression,
        "normalized_options": verdict.options, "category": verdict.category,
    }


def _matched_rule_result(matches, expression, verdict, observed_at):
    priority = max(SCOPE_PRIORITY[rule["scope"]] for rule in matches)
    selected = [rule for rule in matches if SCOPE_PRIORITY[rule["scope"]] == priority]
    outcome_priority = {"allow": 0, "review": 1, "deny": 2}
    outcome = max((rule["outcome"] for rule in selected), key=outcome_priority.get)
    reason = "; ".join(sorted({rule["reason"] for rule in selected}))
    rule_ids = sorted({rule["id"] for rule in selected})
    return _policy_result(outcome, reason, rule_ids, expression, verdict, observed_at)


def _default_policy_result(default, expression, verdict, observed_at):
    restrictive = {
        licenses.UNKNOWN,
        licenses.WEAK_COPYLEFT,
        licenses.STRONG_COPYLEFT,
        licenses.NETWORK_COPYLEFT,
        licenses.NON_COMMERCIAL,
    }
    if verdict.category in restrictive:
        outcome = "deny" if default == "deny" else "review"
        reason = (
            "Licence is missing or cannot be confidently identified."
            if verdict.category == licenses.UNKNOWN
            else "No explicit policy rule matched; restrictive or non-SPDX licences require review."
        )
    else:
        outcome = default
        reason = "No matching licence policy rule; using the configured default."
    return _policy_result(outcome, reason, [], expression, verdict, observed_at)


def _policy_result(outcome, reason, rule_ids, expression, verdict, observed_at):
    status = {"allow": "compliant", "deny": "violation", "review": "review_required"}[outcome]
    return {
        "outcome": outcome, "status": status, "rule_ids": rule_ids,
        "reason": reason, "exception": None, "observed_at": observed_at.isoformat(),
        "raw_expression": expression, "normalized_options": verdict.options,
        "category": verdict.category,
    }


def evaluate_dependency(dependency: dict[str, Any], policies: list[dict[str, Any]], context: dict[str, str], observed_at: datetime | None = None) -> dict[str, Any]:
    observed_at = observed_at or datetime.now(timezone.utc)
    raw = str(dependency.get("license") or dependency.get("license_raw") or dependency.get("license_spdx") or "").strip()
    expression = str(dependency.get("license_expression") or raw)
    verdict = licenses.evaluate(expression)
    default = _policy_defaults(policies)
    matches, exceptions = _collect_policy_matches(
        policies, dependency, verdict, context, observed_at.date()
    )
    exception = _selected_exception(exceptions, matches)
    if exception:
        return _exception_result(exception, expression, verdict, observed_at)
    if matches:
        return _matched_rule_result(matches, expression, verdict, observed_at)
    return _default_policy_result(default, expression, verdict, observed_at)


def evaluate_dependencies(dependencies: list[dict[str, Any]], policies: list[dict[str, Any]], context: dict[str, str], observed_at: datetime | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    results, findings = [], []
    for dependency in dependencies:
        result = evaluate_dependency(dependency, policies, context, observed_at)
        item = {**dependency, "license_policy": result}
        results.append(item)
        if result["outcome"] == "deny":
            findings.append(_policy_finding(dependency, result, "REPO-LIC-007", "high", "violates the configured licence policy"))
        elif result["outcome"] == "review" and result["rule_ids"]:
            findings.append(_policy_finding(dependency, result, "REPO-LIC-008", "medium", "requires licence review under the configured policy"))
    return results, findings


def _policy_finding(dependency: dict[str, Any], result: dict[str, Any], rule_id: str, severity: str, summary: str) -> dict[str, Any]:
    evidence = {
        "package": dependency.get("name", ""),
        "ecosystem": dependency.get("ecosystem", ""),
        "version": dependency.get("version", ""),
        "license": dependency.get("license") or dependency.get("license_raw") or dependency.get("license_spdx") or "",
        "license_expression": result["raw_expression"],
        "license_category": result["category"],
        "license_source": (dependency.get("license_provenance") or {}).get("source"),
        "license_observed_at": (dependency.get("license_provenance") or {}).get("observed_at"),
        "policy_outcome": result["outcome"],
        "policy_rules": result["rule_ids"],
        "policy_reason": result["reason"],
        "observed_at": result["observed_at"],
    }
    return make_finding(
        rule_id,
        severity,
        result["reason"],
        "Review the licence obligations with the owner and legal team, then update the policy or record a time-bound exception.",
        str(dependency.get("manifest") or ""),
        evidence,
        title=f"{dependency.get('name', 'Dependency')} {summary}.",
        confidence="firm",
    )


def summarize_policy_results(results: list[dict[str, Any]], policy_hash: str, observed_at: str) -> dict[str, Any]:
    statuses = [item.get("license_policy", {}).get("status", "") for item in results]
    return {
        "evaluated": len(statuses),
        "compliant": statuses.count("compliant"),
        "violations": statuses.count("violation"),
        "review_required": statuses.count("review_required"),
        "exceptions": statuses.count("compliant_with_exception"),
        "policy_hash": policy_hash,
        "observed_at": observed_at,
    }
