"""Run every repository analysis and assemble one JSON report."""

from __future__ import annotations

import json
import re
import fnmatch
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from backend.repository import licenses as licensing
from backend.repository.config import load_config
from backend.repository.code_security import analyse_code_security
from backend.repository.findings import (
    CONFIRMED,
    FIRM,
    TENTATIVE,
    code_security_finding,
    make_finding,
    quality_finding,
)
from backend.repository.health import health_summary
from backend.repository.iac import is_infrastructure_file
from backend.repository.manifests import (
    DEVELOPMENT,
    Dependency,
    discover_dependencies_with_limitations,
    iter_files,
    normalize_package,
    PARSERS,
    UNSUPPORTED_MANIFESTS,
)
from backend.repository.mendix import analyse_mendix
from backend.repository.quality import SOURCE_SUFFIXES, analyse_quality
from backend.repository.reachability import IMPORTED, NOT_IMPORTED, ReachabilityIndex
from backend.repository.registry import (
    Fetcher,
    PackageInfo,
    RepositoryActivity,
    offline_fetcher,
    parse_time,
)
from backend.repository.sbom import purl
from backend.repository.supply_chain import load_policy
from backend.repository.license_policy import evaluate_dependencies, load_repository_policy, policy_digest
from backend.repository.supply_chain_scanner import SupplyChainScannerMixin
from backend.repository.versions import compare, release_parts
from backend.repository.vulnerabilities import (
    Poster,
    Vulnerability,
    find_vulnerabilities,
)
from backend.risk.scoring import summarize

SCHEMA = "secguard.repository-report/1"

def _license_registry_source(ecosystem: str) -> str | None:
    return {
        "pypi": "https://pypi.org",
        "npm": "https://registry.npmjs.org",
        "rubygems": "https://rubygems.org",
        "cargo": "https://crates.io",
        "nuget": "https://api.nuget.org",
        "go": "https://proxy.golang.org",
        "pub": "https://pub.dev",
        "maven": "https://repo1.maven.org/maven2",
        "packagist": "https://repo.packagist.org",
        "swifturl": "https://swiftpackageindex.com",
        "cocoapods": "https://trunk.cocoapods.org",
    }.get(ecosystem.lower())


def _license_fields(info: PackageInfo | None, verdict: Any, ecosystem: str, observed_at: str) -> dict[str, Any]:
    raw = info.license if info is not None else ""
    single = len(verdict.options) == 1 and verdict.category != licensing.UNKNOWN
    return {
        "license": raw,
        "license_raw": raw,
        "license_expression": verdict.expression,
        "license_options": verdict.options,
        "license_spdx": verdict.options[0] if single else "",
        "license_category": verdict.category,
        "license_provenance": {
            "source": _license_registry_source(ecosystem) if info is not None else None,
            "observed_at": observed_at,
        },
        "registry": info.to_dict() if info is not None else None,
    }


def _project_license(root: Path) -> str:
    texts: dict[str, str] = {}

    for candidate in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"):
        path = root / candidate

        if path.is_file():
            texts["LICENSE"] = path.read_text(encoding="utf-8", errors="replace")
            break

    package_json = root / "package.json"

    if package_json.is_file():
        try:
            declared = json.loads(package_json.read_text(encoding="utf-8")).get("license")
            if isinstance(declared, str):
                texts["declared"] = declared
        except (ValueError, AttributeError):
            pass

    pyproject = root / "pyproject.toml"

    if "declared" not in texts and pyproject.is_file():
        match = re.search(r'^license\s*=\s*(?:\{\s*text\s*=\s*)?"([^"]+)"', pyproject.read_text(encoding="utf-8"), re.MULTILINE)
        if match:
            texts["declared"] = match.group(1)

    return licensing.project_license(texts)


def _location(dependency: Dependency) -> str:
    if dependency.line:
        return f"{dependency.manifest}:{dependency.line}"

    return dependency.manifest


def _freshness(dependency: Dependency, info: PackageInfo | None) -> dict[str, Any]:
    if info is None or not info.latest or not dependency.version:
        return {}

    current = release_parts(dependency.ecosystem, dependency.version)
    latest = release_parts(dependency.ecosystem, info.latest)
    behind = _version_gap(current, latest)
    libyears = _libyears(dependency, info)

    return {
        "latest": info.latest,
        "behind": behind,
        "libyears": libyears if libyears is not None else 0.0,
        "up_to_date": compare(dependency.ecosystem, dependency.version, info.latest) >= 0,
    }


def _version_gap(current: tuple[int, int, int], latest: tuple[int, int, int]) -> dict[str, int]:
    major = max(latest[0] - current[0], 0)
    minor = max(latest[1] - current[1], 0) if major == 0 else 0
    patch = max(latest[2] - current[2], 0) if major == 0 and minor == 0 else 0
    return {"major": major, "minor": minor, "patch": patch}


def _libyears(dependency: Dependency, info: PackageInfo) -> float | None:
    released = parse_time(info.released(dependency.version))
    newest = parse_time(info.released(info.latest) or info.latest_release)

    if not released or not newest:
        return None
    if compare(dependency.ecosystem, info.latest, dependency.version) <= 0:
        return None

    return round(max((newest - released).days / 365.25, 0.0), 2)


def _vulnerability_confidence(dependency: Dependency, reach: str) -> str:
    if reach == NOT_IMPORTED or dependency.scope == DEVELOPMENT:
        return TENTATIVE
    if reach == IMPORTED:
        return CONFIRMED
    return FIRM


def _reach_note(reach: str) -> str:
    return {
        IMPORTED: " First-party code imports this package.",
        NOT_IMPORTED: " No first-party code imports this package, so the vulnerable code is unlikely to be reachable.",
    }.get(reach, "")


def _vulnerability_recommendation(dependency, vulnerability, fix) -> str:
    if fix and fix.target:
        upgrade = f"Upgrade {dependency.name} from {dependency.version} to {fix.target}"

        if fix.breaking and fix.non_breaking_target:
            upgrade += (
                f" ({fix.target} is a major upgrade; {fix.non_breaking_target} stays on your "
                "current major line but does not clear every advisory)"
            )
        elif fix.breaking:
            upgrade += f" ({fix.target} is a major upgrade: review its changelog for breaking changes)"
        else:
            upgrade += ", a compatible upgrade that clears every known advisory"

        return upgrade + "."

    if vulnerability.minimum_fix:
        return f"Upgrade {dependency.name} to at least {vulnerability.minimum_fix}."

    return (
        f"No fixed release of {dependency.name} is published; replace the package or "
        "mitigate the vulnerable feature."
    )


class RepositoryScanner(SupplyChainScannerMixin):
    def __init__(
        self,
        root: Path,
        fetch: Fetcher = offline_fetcher,
        post: Poster | None = None,
        github_fetch: Fetcher | None = None,
        today: datetime | None = None,
        mendix_model: Path | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.exclude_paths: tuple[str, ...] = ()
        self.test_path_patterns: tuple[str, ...] = ()
        self.secret_history: bool | None = None
        self.git_history_coverage: dict[str, Any] = {}
        self.source_security_coverage: dict[str, Any] = {}
        self.mendix_model = mendix_model
        self.progress_callback: Callable[[str], None] | None = None
        self.mendix_diagnostics: Path | None = None
        self.offline_snapshot = None
        self.offline_mode = False
        self.fetch = fetch
        self.post = post
        self.github_fetch = github_fetch
        self.today = today or datetime.now(timezone.utc)
        self.supply_chain_policy = load_policy(self.root)
        self.license_policy = load_repository_policy(self.root)
        self.repository_context = {"portfolio": "portfolio", "repository": self.root.name}
        self.suppressed_supply_chain_findings: list[dict[str, Any]] = []
        self.reachability = ReachabilityIndex(root)
        self._info: dict[tuple[str, str], PackageInfo | None] = {}
        self._activity: dict[str, RepositoryActivity | None] = {}




    def _collect_dependency_data(
        self,
        dependencies: list[Dependency],
        vulnerabilities: dict[int, list[Vulnerability]],
        remediations: dict[int, Any],
        project_category: str,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        findings: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []
        advisories: list[dict[str, Any]] = []
        package_findings: set[tuple[str, str, str]] = set()
        for index, dependency in enumerate(dependencies):
            record, dependency_findings = self._collect_one_dependency(
                index,
                dependency,
                vulnerabilities,
                remediations,
                project_category,
                advisories,
            )
            records.append(record)
            findings.extend(dependency_findings[0])
            once = (
                dependency.ecosystem,
                normalize_package(dependency.ecosystem, dependency.name),
            )
            for finding in dependency_findings[1]:
                identity = (*once, finding["rule_id"])
                if identity not in package_findings:
                    package_findings.add(identity)
                    findings.append(finding)
        return records, findings, advisories

    def _collect_one_dependency(
        self,
        index: int,
        dependency: Dependency,
        vulnerabilities: dict[int, list[Vulnerability]],
        remediations: dict[int, Any],
        project_category: str,
        advisories: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], tuple[list[dict[str, Any]], list[dict[str, Any]]]]:
        info = self.info(dependency)
        reach_evidence = self.reachability.evidence(dependency)
        reach = str(reach_evidence["status"])
        verdict = licensing.evaluate(info.license if info else "")
        freshness = _freshness(dependency, info)
        activity = self.activity(info.repository) if info else None
        package_url = purl(dependency.ecosystem, dependency.name, dependency.version)
        found = vulnerabilities.get(index, [])
        fix = remediations.get(index)
        record = {
            **dependency.to_dict(),
            "purl": package_url,
            **_license_fields(info, verdict, dependency.ecosystem, self.today.isoformat()),
            "reachability": reach,
            "reachability_evidence": reach_evidence,
            "upstream": activity.__dict__ if activity else None,
            "freshness": freshness,
            "vulnerabilities": [item.id for item in found],
            "remediation": fix.to_dict() if fix else None,
        }
        vulnerability_findings = self._vulnerability_findings(
            dependency, found, fix, reach,
            {"package_url": package_url, "advisories": advisories, "reachability_evidence": reach_evidence},
        )
        evaluated, policy_findings = evaluate_dependencies(
            [record], [self.license_policy], self.repository_context, self.today
        )
        record = evaluated[0]
        package_findings = list(
            self._package_findings(
                dependency, info, verdict, project_category, freshness, activity
            )
        )
        package_findings.extend(policy_findings)
        return record, (vulnerability_findings, package_findings)

    def _lookup_vulnerabilities(
        self,
        dependencies: list[Dependency],
    ) -> tuple[dict[int, list[Vulnerability]], dict[int, Any], dict[str, Any]]:
        status: dict[str, Any] = {}
        found, fixes = find_vulnerabilities(
            dependencies,
            post=self.post,
            fetch=self.fetch if self.post is not None else None,
            source_status=status,
        )
        return found, fixes, status

    def _prepare_repository(self, repository):
        repository = dict(repository or {})
        repository.setdefault("name", self.root.resolve().name)
        repository["license"] = repository.get("license") or _project_license(self.root)
        self.repository_context = {
            "portfolio": "portfolio",
            "system_id": str(repository.get("application_id") or ""),
            "system_name": str(repository.get("application_name") or repository.get("name") or ""),
            "repository": str(repository.get("name") or self.root.name),
        }
        category = licensing.evaluate(repository["license"]).category if repository["license"] else licensing.UNKNOWN
        dependencies, manifest_limitations = discover_dependencies_with_limitations(
            self.root, exclude_paths=self.exclude_paths
        )
        self.prefetch_metadata(dependencies)
        for dependency in dependencies:
            self._resolve_range(dependency)
        vulnerabilities, remediations, advisory_status = self._lookup_vulnerabilities(dependencies)
        records, findings, advisories = self._collect_dependency_data(
            dependencies, vulnerabilities, remediations, category
        )
        return repository, category, records, findings, advisories, advisory_status, manifest_limitations

    def _analyse_repository(self, findings):
        mendix, mendix_findings = analyse_mendix(self.root, self.mendix_model, self.mendix_diagnostics, self.exclude_paths)
        findings.extend(mendix_findings)
        history_status: dict[str, Any] = {}
        source_coverage: dict[str, Any] = {}
        findings.extend(
            code_security_finding(issue)
            for issue in analyse_code_security(
                self.root, self.secret_history, history_status, source_coverage, self.exclude_paths
            )
        )
        self.git_history_coverage = history_status
        self.source_security_coverage = source_coverage
        quality = analyse_quality(self.root, self.test_path_patterns, self.exclude_paths)
        quality_findings = [quality_finding(issue) for issue in quality.issues]
        findings.sort(key=lambda item: -int(item["risk"]["score"]))
        quality_findings.sort(key=lambda item: -int(item["risk"]["score"]))
        return mendix, quality, quality_findings

    def _build_report(self, prepared, analysis):
        repository, category, records, findings, advisories, advisory_status, manifest_limitations = prepared
        mendix, quality, quality_findings = analysis
        freshness = self._freshness_summary(records)
        scan = _scan_coverage(mendix, advisory_status, records, repository, manifest_limitations)
        if self.offline_mode and self.offline_snapshot is None:
            scan["coverage"]["offline_snapshot"] = {"status": "not_provided"}
            scan["limitations"].append({
                "platform": "Offline metadata",
                "path": "",
                "reason": "Offline mode was selected without a metadata bundle; package registry and advisory intelligence is unavailable.",
            })
            scan["status"] = "partial"
        if self.offline_snapshot is not None:
            snapshot_coverage = self.offline_snapshot.coverage()
            scan["coverage"]["offline_snapshot"] = snapshot_coverage
            missing = snapshot_coverage["missing_get_responses"] + snapshot_coverage["missing_post_responses"]
            if snapshot_coverage["status"] == "stale" or missing:
                reasons = []
                if snapshot_coverage["status"] == "stale":
                    reasons.append(
                        f"Offline metadata snapshot is {snapshot_coverage['age_days']} days old "
                        f"(maximum allowed {snapshot_coverage['max_age_days']} days)."
                    )
                if missing:
                    reasons.append(
                        f"Offline metadata snapshot lacks {missing} response(s); "
                        "package/advisory intelligence is incomplete."
                    )
                scan["limitations"].append({
                    "platform": "Offline metadata",
                    "path": "",
                    "reason": " ".join(reasons),
                })
                scan["status"] = "partial"
        _apply_history_coverage(scan, self.git_history_coverage)
        _apply_source_security_coverage(scan, self.source_security_coverage)
        unsupported, has_supported_analysis = _unsupported_manifest_limitations(
            self.root, exclude_paths=self.exclude_paths
        )
        _apply_manifest_coverage(scan, unsupported, has_supported_analysis, mendix, records)
        return self._report_payload(prepared, analysis, freshness, scan)

    def _report_payload(self, prepared, analysis, freshness, scan):
        repository, category, records, findings, advisories, advisory_status, _ = prepared
        mendix, quality, quality_findings = analysis
        report = {
            "schema": SCHEMA,
            "generated_at": self.today.isoformat(),
            "supply_chain": {
                "policy": {
                    "new_package_days": self.supply_chain_policy.new_package_days,
                    "low_adoption_weekly_downloads": self.supply_chain_policy.low_adoption_weekly_downloads,
                    "unmaintained_years": self.supply_chain_policy.unmaintained_years,
                    "minimum_commits_per_year": self.supply_chain_policy.minimum_commits_per_year,
                },
                "suppressed_findings": self.suppressed_supply_chain_findings,
            },
            "scan": scan,
            "repository": repository,
            "statistics": self._statistics(records, advisory_status),
            "dependencies": records,
            "vulnerabilities": advisories,
            "advisory_sources": {"osv": advisory_status},
            "licenses": {
                "project": repository["license"],
                "project_category": category,
                "categories": self._license_counts(records),
                "policy": self._license_policy_summary(records),
            },
            "license_policy": self._license_policy_summary(records),
            "license_policy_config": self.license_policy,
            "freshness": freshness,
            "quality": {
                "metrics": quality.metrics(),
                "hotspots": quality.hotspots(),
                "refactoring": quality.refactoring_plan(),
                "findings": quality_findings,
            },
            "findings": findings,
            "summary": summarize(findings),
            "health": health_summary(findings, freshness, quality.metrics(), scan),
            "maintainability": quality.maintainability(),
        }
        if mendix:
            report["mendix"] = mendix
        return report

    def _progress(self, message: str) -> None:
        if self.progress_callback is not None:
            self.progress_callback(message)

    def run(self, repository: dict[str, Any] | None = None) -> dict[str, Any]:
        self._progress("Preparing repository and dependency inventory.")
        prepared = self._prepare_repository(repository)
        self._progress("Analysing dependencies, source security and Mendix models.")
        analysis = self._analyse_repository(prepared[3])
        self._progress("Assembling the scan report.")
        report = self._build_report(prepared, analysis)
        self._progress("Scan complete.")
        return report

    def _statistics(
        self,
        records: list[dict[str, Any]],
        advisory_status: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        advisory_status = advisory_status or {}
        direct = sum(1 for record in records if record["direct"])
        return {
            "dependencies": len(records),
            "direct": direct,
            "transitive": len(records) - direct,
            "vulnerable": sum(1 for record in records if record["vulnerabilities"]),
            "ecosystems": sorted({record["ecosystem"] for record in records}),
            "registry_lookups": self.fetch is not offline_fetcher,
            "advisory_lookups": self.post is not None,
            "advisory_lookup_status": advisory_status.get("status", "unknown"),
            "advisory_coverage_complete": advisory_status.get("status") in {"available", "not_applicable"},
        }

    def _license_policy_summary(self, records: list[dict[str, Any]]) -> dict[str, Any]:
        outcomes = [record.get("license_policy") or {} for record in records]
        counts = {
            "evaluated": len(outcomes),
            "compliant": sum(item.get("status") == "compliant" for item in outcomes),
            "violations": sum(item.get("status") == "violation" for item in outcomes),
            "review_required": sum(item.get("status") == "review_required" for item in outcomes),
            "exceptions": sum(item.get("status") == "compliant_with_exception" for item in outcomes),
        }
        return {
            **counts,
            "policy_hash": policy_digest(self.license_policy),
            "observed_at": self.today.isoformat(),
            "scope": "repository",
        }

    @staticmethod
    def _license_counts(records: list[dict[str, Any]]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for record in records:
            category = record["license_category"]
            if category:
                counts[category] = counts.get(category, 0) + 1
        return counts

    # ------------------------------------------------------------------

    def _vulnerability_findings(self, dependency, found, fix, reach, context):
        package_url = context["package_url"]
        advisories = context["advisories"]
        reach_evidence = context["reachability_evidence"]
        results = []

        for vulnerability in found:
            advisory = {**vulnerability.to_dict(), "purl": package_url, "manifest": dependency.manifest, "line": dependency.line}
            advisories.append(advisory)

            results.append(
                make_finding(
                    "REPO-DEP-001",
                    vulnerability.severity,
                    f"{dependency.name} {dependency.version} is affected by {vulnerability.id}"
                    f"{' (' + ', '.join(vulnerability.aliases[:2]) + ')' if vulnerability.aliases else ''}: "
                    f"{vulnerability.summary}{_reach_note(reach)}",
                    _vulnerability_recommendation(dependency, vulnerability, fix),
                    _location(dependency),
                    {
                        "package": dependency.name,
                        "ecosystem": dependency.ecosystem,
                        "version": dependency.version,
                        "purl": package_url,
                        "advisory": vulnerability.id,
                        "aliases": vulnerability.aliases,
                        "cvss": vulnerability.cvss,
                        "fixed_in": vulnerability.fixed,
                        "minimum_fix": vulnerability.minimum_fix,
                        "upgrade_to": fix.target if fix else "",
                        "non_breaking_upgrade": fix.non_breaking_target if fix else "",
                        "breaking_upgrade": fix.breaking if fix else False,
                        "reachability": reach,
                        "reachability_evidence": reach_evidence,
                        "scope": dependency.scope,
                        "direct": dependency.direct,
                        "manifest": dependency.manifest,
                        "line": dependency.line,
                    },
                    confidence=_vulnerability_confidence(dependency, reach),
                    title=f"{dependency.name} {dependency.version}: {vulnerability.id}",
                    references=[vulnerability.url, *vulnerability.references[:3]],
                )
            )

        return results

    @staticmethod
    def _freshness_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
        counts = {
            "known": 0,
            "up_to_date": 0,
            "outdated": 0,
            "major_behind": 0,
            "minor_behind": 0,
        }
        libyears = 0.0
        current = 0

        for record in records:
            item = record["freshness"]
            if not item:
                continue

            behind = item["behind"]
            counts["known"] += 1
            counts["up_to_date" if item["up_to_date"] else "outdated"] += 1
            counts["major_behind"] += behind["major"] > 0
            counts["minor_behind"] += behind["major"] == 0 and behind["minor"] > 0
            current += behind["major"] == 0 and behind["minor"] == 0
            libyears += item.get("libyears") or 0

        return {
            **counts,
            "libyears": round(libyears, 2),
            "freshness_index": round(100 * current / counts["known"]) if counts["known"] else None,
        }













def _mendix_scan_limitations(projects: list[dict[str, Any]]) -> list[dict[str, str]]:
    limitations = []
    for item in projects:
        if not item.get("analyzed"):
            limitations.append({
                "platform": "Mendix",
                "path": item["path"],
                "reason": item.get("reason", "Model analysis was not completed."),
            })
        for gap in item.get("coverage_limitations") or []:
            limitations.append({
                "platform": "Mendix model coverage",
                "path": item["path"],
                "reason": str(gap)[:300],
            })
    return limitations


def _dependency_scan_limitations(
    records: list[dict[str, Any]], advisory_state: str
) -> list[dict[str, str]]:
    versioned = [item for item in records if item.get("version")]
    unversioned = len(records) - len(versioned)
    limitations = []
    if versioned and advisory_state not in {"available", "not_applicable"}:
        limitations.append({
            "platform": "Dependencies",
            "path": "",
            "reason": f"Vulnerability advisory coverage is incomplete: {advisory_state}.",
        })
    if unversioned:
        limitations.append({
            "platform": "Dependencies",
            "path": "",
            "reason": (
                f"{unversioned} discovered dependencies have no resolved version; "
                "advisory matching for those packages is incomplete."
            ),
        })
    return limitations


def _ecosystem_record(ecosystem: str, items: list[dict[str, Any]], advisory_state: str) -> dict[str, Any]:
    versioned = [item for item in items if item.get("version")]
    return {
        "ecosystem": ecosystem,
        "dependencies": len(items),
        "versioned_dependencies": len(versioned),
        "unresolved_dependencies": len(items) - len(versioned),
        "advisory_status": advisory_state if versioned else "not_applicable",
        "manifests": sorted({str(item.get("manifest") or "") for item in items if item.get("manifest")}),
    }


def _ecosystem_coverage(records: list[dict[str, Any]], advisory_state: str) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        ecosystem = str(record.get("ecosystem") or "unknown")
        groups.setdefault(ecosystem, []).append(record)
    return [
        _ecosystem_record(ecosystem, items, advisory_state)
        for ecosystem, items in sorted(groups.items())
    ]


def _unsupported_manifest_entries(root: Path, files: list[Path]) -> list[dict[str, str]]:
    relative_paths = {path.relative_to(root).as_posix() for path in files}
    counterpart = {"Gemfile": "Gemfile.lock", "Pipfile": "Pipfile.lock", "composer.json": "composer.lock"}
    limitations = []
    for path in files:
        platform = UNSUPPORTED_MANIFESTS.get(path.name)
        lock_name = counterpart.get(path.name)
        lock_path = (path.parent / lock_name).relative_to(root).as_posix() if lock_name else ""
        if platform and not (lock_path and lock_path in relative_paths):
            limitations.append({
                "platform": platform,
                "path": path.relative_to(root).as_posix(),
                "reason": f"{platform} dependency metadata is not analysed by this scanner version.",
            })
    return limitations


def _has_supported_analysis(root: Path, files: list[Path]) -> bool:
    for path in files:
        relative = path.relative_to(root).as_posix()
        if path.suffix.lower() in SOURCE_SUFFIXES or is_infrastructure_file(relative):
            return True
        if any(pattern.search(relative) for pattern, _parser in PARSERS):
            return True
    return False


def _unsupported_manifest_limitations(
    root: Path, exclude_paths: tuple[str, ...] = ()
) -> tuple[list[dict[str, str]], bool]:
    files = list(iter_files(root, exclude_paths=exclude_paths))
    return _unsupported_manifest_entries(root, files), _has_supported_analysis(root, files)


def _apply_history_coverage(scan: dict[str, Any], history: dict[str, Any] | None) -> None:
    history = history or {"status": "not_applicable"}
    scan["coverage"]["git_history"] = history
    state = str(history.get("status") or "unknown")
    if state in {"completed", "not_applicable"}:
        return
    if state == "disabled":
        reason = "Git-history secret scanning was disabled; deleted-secret coverage is incomplete."
    elif history.get("timed_out"):
        reason = "Git-history secret scanning exceeded its time limit before all selected commits were analysed."
    elif history.get("shallow_repository"):
        reason = "The checkout is shallow; earlier Git history was not available for secret scanning."
    elif state == "partial":
        reason = f"Git-history secret scanning was limited to {history.get('commit_limit', 0)} commits."
    else:
        reason = "Git-history secret scanning could not complete."
    scan["limitations"].append({"platform": "Secret history", "path": "", "reason": reason})
    scan["status"] = "partial"


def _source_ledger_reason(coverage: dict[str, Any]) -> str | None:
    eligible = int(coverage.get("source_files_eligible") or 0)
    analysed = int(coverage.get("source_files_analysed") or 0)
    skipped = int(coverage.get("source_files_skipped") or 0)
    if eligible == analysed + skipped:
        return None
    return (
        f"Source input ledger mismatch: {eligible} eligible file(s), "
        f"{analysed} analysed and {skipped} explicitly skipped; "
        "unaccounted inputs keep the scan partial."
    )


def _source_read_error_reasons(coverage: dict[str, Any]) -> list[str]:
    source_errors = coverage.get("source_analysis_errors") or []
    archive_errors = coverage.get("archive_errors") or []
    reasons = []
    if source_errors:
        reasons.append(
            f"{len(source_errors)} source/archive input(s) could not be read; see the exact path and error type in coverage details."
        )
    if archive_errors:
        reasons.append(f"{len(archive_errors)} MPK archive(s) could not be fully inspected.")
    return reasons


def _source_security_reasons(coverage: dict[str, Any]) -> list[str]:
    skipped = int(coverage.get("files_skipped") or 0)
    reasons = _source_read_error_reasons(coverage)
    ledger_reason = _source_ledger_reason(coverage)
    if skipped:
        reasons.insert(
            0,
            f"{skipped} source file or MPK archive member(s) were skipped because of "
            "file-size limits, archive safety limits or input read errors.",
        )
    if ledger_reason:
        reasons.append(ledger_reason)
    return reasons


def _apply_source_security_coverage(
    scan: dict[str, Any], source_coverage: dict[str, Any] | None
) -> None:
    coverage = source_coverage or {
        "status": "completed",
        "files_skipped": 0,
        "max_file_bytes": 1024 * 1024,
        "skipped_paths": [],
        "skipped_paths_omitted": 0,
    }
    scan["coverage"]["source_security"] = coverage
    scan["coverage"]["repository_traversal"] = coverage.get("repository_traversal") or {}
    reasons = _source_security_reasons(coverage)
    if not reasons:
        return
    scan["limitations"].append({
        "platform": "Source security",
        "path": "",
        "reason": " ".join(reasons) + " Code, secret and infrastructure checks are incomplete for the skipped content.",
    })
    scan["status"] = "partial"


def _unresolved_dependency_limitations(records: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [{
        "platform": str(record.get("ecosystem") or "Dependencies"),
        "path": str(record.get("manifest") or ""),
        "reason": (
            f"Version for {record.get('name') or 'dependency'} could not be resolved "
            "from the manifest, lockfile or supported registry; vulnerability coverage is incomplete."
        ),
    } for record in records if not record.get("version")]


def _apply_manifest_coverage(
    scan: dict[str, Any],
    unsupported: list[dict[str, str]],
    has_supported_analysis: bool,
    mendix: dict[str, Any] | None,
    records: list[dict[str, Any]],
) -> None:
    if unsupported:
        scan["limitations"].extend(unsupported)
    unresolved = _unresolved_dependency_limitations(records)
    if unresolved:
        scan["limitations"].extend(unresolved)
        scan["status"] = "partial"
    supported = has_supported_analysis or bool(mendix and mendix.get("analyzed"))
    if not supported and not records:
        scan["limitations"].append({
            "platform": "Repository",
            "path": "",
            "reason": "No supported source files, infrastructure files, dependency manifests, or analysed models were found.",
        })
        if scan["status"] != "partial":
            scan["status"] = "unsupported"
    elif unsupported:
        scan["status"] = "partial"
    scan["coverage"]["unsupported_manifests"] = len(unsupported)


def _count_mendix_projects(projects: list[dict[str, Any]], predicate) -> int:
    return sum(1 for item in projects if predicate(item))


def _mendix_coverage_metrics(projects: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "mendix_projects": len(projects),
        "mendix_projects_analyzed": _count_mendix_projects(projects, lambda item: bool(item.get("analyzed"))),
        "mendix_projects_exported": _count_mendix_projects(projects, lambda item: bool(item.get("analyzed"))),
        "mendix_projects_fully_covered": _count_mendix_projects(
            projects, lambda item: bool(item.get("analyzed")) and item.get("coverage_status") == "complete"
        ),
        "mendix_projects_partial_model_coverage": _count_mendix_projects(
            projects, lambda item: item.get("coverage_status") == "partial"
        ),
        "mendix_projects_coverage_unknown": _count_mendix_projects(
            projects, lambda item: bool(item.get("analyzed")) and item.get("coverage_status") == "unknown"
        ),
        "mendix_projects_incomplete": _count_mendix_projects(
            projects, lambda item: not item.get("analyzed") or item.get("coverage_status") != "complete"
        ),
    }


def _dependency_coverage_metrics(
    records: list[dict[str, Any]], advisory: dict[str, Any], advisory_state: str
) -> dict[str, Any]:
    versioned = [item for item in records if item.get("version")]
    return {
        "dependencies": len(records),
        "versioned_dependencies": len(versioned),
        "unresolved_dependencies": len(records) - len(versioned),
        "ecosystems": sorted({str(item.get("ecosystem") or "") for item in records if item.get("ecosystem")}),
        "ecosystem_coverage": _ecosystem_coverage(records, advisory_state),
        "advisory_source": advisory.get("source", "OSV"),
        "advisory_status": advisory_state,
        "advisory_coverage_complete": advisory_state in {"available", "not_applicable"},
    }


def _scan_coverage_metrics(
    records: list[dict[str, Any]], projects: list[dict[str, Any]],
    advisory: dict[str, Any], advisory_state: str,
) -> dict[str, Any]:
    return {
        **_dependency_coverage_metrics(records, advisory, advisory_state),
        **_mendix_coverage_metrics(projects),
    }

def _scan_provenance(metadata: dict[str, Any]) -> dict[str, str]:
    return {
        "provider": metadata.get("provider", ""),
        "commit": metadata.get("commit", ""),
        "ref": metadata.get("ref", ""),
        "trigger": metadata.get("trigger", ""),
    }


def _normalise_advisory_state(
    advisory: dict[str, Any], records: list[dict[str, Any]]
) -> str:
    state = str(advisory.get("status") or "unknown")
    has_versioned = any(item.get("version") for item in records)
    if not has_versioned and state in {"disabled", "unknown"}:
        return "not_applicable"
    return state


def _scan_result_status(limitations: list[dict[str, str]]) -> str:
    return "partial" if limitations else "completed"

def _scan_coverage(
    mendix: dict[str, Any] | None,
    advisory_status: dict[str, Any] | None = None,
    dependencies: list[dict[str, Any]] | None = None,
    repository: dict[str, Any] | None = None,
    manifest_limitations: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Describe what this run actually analysed; incomplete coverage is never clean."""
    projects = (mendix or {}).get("projects", [])
    records = dependencies or []
    advisory = advisory_status or {}
    metadata = repository or {}
    advisory_state = _normalise_advisory_state(advisory, records)
    mendix_limitations = _mendix_scan_limitations(projects)
    limitations = mendix_limitations + _dependency_scan_limitations(records, advisory_state) + list(manifest_limitations or [])
    return {
        "status": _scan_result_status(limitations),
        "coverage": _scan_coverage_metrics(
            records, projects, advisory, advisory_state
        ),
        "provenance": _scan_provenance(metadata),
        "limitations": limitations,
    }

def _configure_scanner(root: Path, options: dict[str, Any], config: dict[str, Any]):
    secret_history = options.pop("secret_history", None)
    progress_callback = options.pop("progress_callback", None)
    diagnostics = options.pop("mendix_diagnostics", None)
    offline_snapshot = options.pop("offline_snapshot", None)
    offline_mode = options.pop("offline_mode", False)
    exclude_paths = (*config["scan"]["exclude_paths"], *options.pop("exclude_paths", ()))
    test_patterns = (*config["scan"]["test_path_patterns"], *options.pop("test_path_patterns", ()))
    scanner = RepositoryScanner(root, **options)
    scanner.exclude_paths = tuple(
        str(path).strip("/").replace("\\", "/")
        for path in dict.fromkeys(exclude_paths) if str(path).strip("/")
    )
    scanner.test_path_patterns = tuple(
        str(pattern).replace("\\", "/").lstrip("/")
        for pattern in dict.fromkeys(test_patterns) if str(pattern).strip()
    )
    scanner.secret_history = secret_history
    scanner.progress_callback = progress_callback
    scanner.mendix_diagnostics = Path(diagnostics) if diagnostics else None
    scanner.offline_snapshot = offline_snapshot
    scanner.offline_mode = bool(offline_mode)
    return scanner

def _apply_config_owners(report: dict[str, Any], owners: dict[str, str]) -> None:
    for finding in report.get("findings", []):
        location = str(finding.get("location") or "")
        path = location.rsplit(":", 1)[0] if location.rsplit(":", 1)[-1].isdigit() else location
        for pattern, owner in owners.items():
            if fnmatch.fnmatchcase(path, pattern):
                finding["owner"] = owner
                break


def _config_report(root: Path, config: dict[str, Any]) -> dict[str, Any]:
    return {
        "file": "secguard.yml" if (root / "secguard.yml").is_file() else None,
        "version": config["version"],
        "gate": config["gate"],
    }


def scan_repository(root: Path, repository: dict[str, Any] | None = None, **options: Any) -> dict[str, Any]:
    root = Path(root).resolve()
    config = load_config(root)
    scanner = _configure_scanner(root, options, config)
    started = time.perf_counter()
    report = scanner.run(repository)
    duration_ms = max(0, int((time.perf_counter() - started) * 1000))
    scan = report.setdefault("scan", {})
    scan["duration_ms"] = duration_ms
    _apply_config_owners(report, config["owners"])
    report["configuration"] = _config_report(root, config)
    return report
