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
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        return None
    return [item.strip() for item in value]


def _clean_rule(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    identifier = str(raw.get("id") or "").strip()
    scope = str(raw.get("scope") or "").strip().lower()
    target = str(raw.get("target") or "").strip()
    outcome = str(raw.get("outcome") or "").strip().lower()
    reason = str(raw.get("reason") or "").strip()
    if not identifier or scope not in SCOPES or not target or outcome not in OUTCOMES or len(reason) < 10:
        return None
    selectors = {}
    for field in ("categories", "license_ids", "ecosystems", "packages"):
        values = _string_list(raw.get(field, []))
        if values is None:
            return None
        selectors[field] = values
    if not any(selectors.values()) and raw.get("all") is not True:
        return None
    valid_categories = set(licenses.CATEGORIES.values()) | {licenses.UNKNOWN}
    if any(category not in valid_categories for category in selectors["categories"]):
        return None
    selectors["license_ids"] = [licenses.normalize(item) for item in selectors["license_ids"]]
    return {"id": identifier, "scope": scope, "target": target, "outcome": outcome, "reason": reason, **selectors}


def _clean_exception(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, dict):
        return None
    scope = str(raw.get("scope") or "").strip().lower()
    target = str(raw.get("target") or "").strip()
    ecosystem = str(raw.get("ecosystem") or "").strip().lower()
    package = str(raw.get("package") or "").strip()
    reason = str(raw.get("reason") or "").strip()
    owner = str(raw.get("owner") or "").strip()
    expires = str(raw.get("expires") or "").strip()
    license_id = licenses.normalize(str(raw.get("license_id") or "").strip())
    try:
        date.fromisoformat(expires)
    except ValueError:
        return None
    if scope not in SCOPES or not target or not ecosystem or not package or len(reason) < 10 or not owner:
        return None
    return {"scope": scope, "target": target, "ecosystem": ecosystem, "package": package, "license_id": license_id, "reason": reason, "owner": owner, "expires": expires}


def validate_policy(document: Any) -> tuple[dict[str, Any] | None, str]:
    if not isinstance(document, dict) or document.get("version") != 1:
        return None, "Policy must be a version 1 JSON object."
    default = str(document.get("default") or "allow").lower()
    if default not in OUTCOMES:
        return None, "Default outcome must be allow, deny or review."
    raw_rules, raw_exceptions = document.get("rules", []), document.get("exceptions", [])
    if not isinstance(raw_rules, list) or len(raw_rules) > MAX_RULES:
        return None, f"Policy may contain at most {MAX_RULES} rules."
    if not isinstance(raw_exceptions, list) or len(raw_exceptions) > MAX_EXCEPTIONS:
        return None, f"Policy may contain at most {MAX_EXCEPTIONS} exceptions."
    rules = [_clean_rule(item) for item in raw_rules]
    if any(item is None for item in rules):
        return None, "Every rule needs a unique ID, scope, target, outcome, rationale and valid selectors."
    if len({item["id"] for item in rules}) != len(rules):
        return None, "Rule IDs must be unique."
    exceptions = [_clean_exception(item) for item in raw_exceptions]
    if any(item is None for item in exceptions):
        return None, "Every exception needs a scope, target, ecosystem, package, owner, rationale and ISO expiry date."
    return {"version": 1, "default": default, "rules": rules, "exceptions": exceptions}, ""


def load_repository_policy(root: Path) -> dict[str, Any]:
    path = Path(root) / ".secguard" / "license-policy.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return dict(DEFAULT_POLICY)
    policy, error = validate_policy(raw)
    return policy if policy is not None else dict(DEFAULT_POLICY)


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
    return target.casefold() in {package_key.casefold(), str(dependency.get("name") or "").casefold()}


def _rule_matches(rule: dict[str, Any], dependency: dict[str, Any], verdict, context: dict[str, str]) -> bool:
    if not _scope_target_matches(rule["scope"], rule["target"], context, dependency):
        return False
    categories = {verdict.category}
    if rule["categories"] and not categories.intersection(rule["categories"]):
        return False
    if rule["license_ids"]:
        allowed_ids = set(rule["license_ids"])
        expression = str(dependency.get("license_expression") or dependency.get("license") or "").upper()
        matched = (
            set(verdict.options).issubset(allowed_ids)
            if " OR " in expression
            else bool(set(verdict.options).intersection(allowed_ids))
        )
        if not matched:
            return False
    if rule["ecosystems"] and str(dependency.get("ecosystem") or "").lower() not in {item.lower() for item in rule["ecosystems"]}:
        return False
    if rule["packages"] and str(dependency.get("name") or "").casefold() not in {item.casefold() for item in rule["packages"]}:
        return False
    return True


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


def evaluate_dependency(dependency: dict[str, Any], policies: list[dict[str, Any]], context: dict[str, str], observed_at: datetime | None = None) -> dict[str, Any]:
    observed_at = observed_at or datetime.now(timezone.utc)
    raw = str(dependency.get("license") or dependency.get("license_raw") or dependency.get("license_spdx") or "").strip()
    expression = str(dependency.get("license_expression") or raw)
    verdict = licenses.evaluate(expression)
    defaults = [policy.get("default", "allow") for policy in policies]
    default = max(defaults or ["allow"], key=lambda item: {"allow": 0, "review": 1, "deny": 2}[item])
    matches = []
    exceptions = []
    for policy in policies:
        matches.extend(rule for rule in policy.get("rules", []) if _rule_matches(rule, dependency, verdict, context))
        exceptions.extend(item for item in policy.get("exceptions", []) if _active_exception(item, dependency, verdict, context, observed_at.date()))
    exception = max(exceptions, key=lambda item: SCOPE_PRIORITY[item["scope"]], default=None)
    rule_priority = max((SCOPE_PRIORITY[rule["scope"]] for rule in matches), default=-1)
    exception_priority = SCOPE_PRIORITY[exception["scope"]] if exception else -1
    if exception and exception_priority >= rule_priority:
        return {
            "outcome": "exception", "status": "compliant_with_exception",
            "rule_ids": [], "reason": exception["reason"], "exception": exception,
            "observed_at": observed_at.isoformat(), "raw_expression": expression,
            "normalized_options": verdict.options, "category": verdict.category,
        }
    if matches:
        priority = rule_priority
        selected = [rule for rule in matches if SCOPE_PRIORITY[rule["scope"]] == priority]
        outcome = max((rule["outcome"] for rule in selected), key=lambda item: {"allow": 0, "review": 1, "deny": 2}[item])
        reason = "; ".join(sorted({rule["reason"] for rule in selected}))
        rule_ids = sorted({rule["id"] for rule in selected})
    else:
        restrictive = {
            licenses.UNKNOWN,
            licenses.WEAK_COPYLEFT,
            licenses.STRONG_COPYLEFT,
            licenses.NETWORK_COPYLEFT,
            licenses.NON_COMMERCIAL,
        }
        outcome = ("deny" if default == "deny" else "review") if verdict.category in restrictive else default
        reason = (
            "Licence is missing or cannot be confidently identified."
            if verdict.category == licenses.UNKNOWN
            else "No explicit policy rule matched; restrictive or non-SPDX licences require review."
            if verdict.category in restrictive
            else "No matching licence policy rule; using the configured default."
        )
        rule_ids = []
    status = {"allow": "compliant", "deny": "violation", "review": "review_required"}[outcome]
    return {
        "outcome": outcome, "status": status, "rule_ids": rule_ids,
        "reason": reason, "exception": None, "observed_at": observed_at.isoformat(),
        "raw_expression": expression, "normalized_options": verdict.options,
        "category": verdict.category,
    }


def evaluate_dependencies(dependencies: list[dict[str, Any]], policies: list[dict[str, Any]], context: dict[str, str], observed_at: datetime | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    results, findings = [], []
    for dependency in dependencies:
        result = evaluate_dependency(dependency, policies, context, observed_at)
        item = {**dependency, "license_policy": result}
        results.append(item)
        if result["outcome"] == "deny":
            findings.append(_policy_finding(dependency, result, "REPO-LIC-007", "high", "violates the configured licence policy"))
        elif result["outcome"] == "review":
            findings.append(_policy_finding(dependency, result, "REPO-LIC-008", "medium", "requires licence review under the configured policy"))
    return results, findings


def _policy_finding(dependency: dict[str, Any], result: dict[str, Any], rule_id: str, severity: str, summary: str) -> dict[str, Any]:
    evidence = {
        "package": dependency.get("name", ""),
        "ecosystem": dependency.get("ecosystem", ""),
        "version": dependency.get("version", ""),
        "license": dependency.get("license") or dependency.get("license_raw") or dependency.get("license_spdx") or "",
        "license_category": result["category"],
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
