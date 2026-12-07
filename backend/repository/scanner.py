"""Run every repository analysis and assemble one JSON report."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.repository import licenses as licensing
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
    package_info,
    parse_time,
    repository_activity,
)
from backend.repository.sbom import purl
from backend.repository.supply_chain import load_policy, suppression_for
from backend.repository.typosquat import typosquat_target
from backend.repository.versions import compare, newest_satisfying, release_parts
from backend.repository.vulnerabilities import (
    Poster,
    Vulnerability,
    find_vulnerabilities,
)
from backend.risk.scoring import summarize

SCHEMA = "secguard.repository-report/1"

UNMAINTAINED_YEARS = 2.0
ABANDONED_YEARS = 4.0
NEW_PACKAGE_DAYS = 90
LOW_ADOPTION_DOWNLOADS = 1000


REGISTRY_SOURCES = {
    "pypi": "https://pypi.org",
    "npm": "https://registry.npmjs.org",
    "go": "https://proxy.golang.org",
    "rubygems": "https://rubygems.org",
    "nuget": "https://api.nuget.org",
    "cargo": "https://crates.io",
    "pub": "https://pub.dev",
}


def _registry_source(ecosystem: str) -> str | None:
    return REGISTRY_SOURCES.get(ecosystem.lower())


def _license_fields(info: PackageInfo | None, verdict: Any) -> dict[str, Any]:
    if info is None:
        return {"license": "", "license_spdx": "", "license_category": "", "registry": None}
    single = len(verdict.options) == 1 and verdict.category != licensing.UNKNOWN
    return {
        "license": info.license,
        "license_spdx": verdict.options[0] if single else "",
        "license_category": verdict.category,
        "registry": info.to_dict(),
    }


def _typosquat_finding(
    name, squat, location, evidence, adoption,
    new_package_days=NEW_PACKAGE_DAYS,
    low_adoption_downloads=LOW_ADOPTION_DOWNLOADS,
) -> dict[str, Any]:
    age_days, downloads = adoption
    suspicious_registry = (age_days is not None and age_days < new_package_days) or (
        downloads is not None and downloads < low_adoption_downloads
    )
    published = f" It was first published {age_days} days ago." if age_days is not None else ""
    adopted = f" It has {downloads} downloads in the last week." if downloads is not None else ""
    return make_finding(
        "REPO-SUP-001",
        "critical" if suspicious_registry else "high",
        f"`{name}` differs from the popular package `{squat.target}` by {squat.technique}." + published + adopted,
        f"Confirm `{name}` is the package you intended. If you meant `{squat.target}`, replace it, "
        "rotate any credentials available to builds that installed it, and review the install scripts it ran.",
        location,
        {**evidence, "lookalike_of": squat.target, "technique": squat.technique, "age_days": age_days, "weekly_downloads": downloads},
        confidence=FIRM if suspicious_registry else TENTATIVE,
    )


def _unmaintained_finding(name, info, activity, idle_years, location, evidence) -> dict[str, Any]:
    commits = activity.commits_last_year if activity else None
    contributors = activity.contributors if activity else None
    detail = f" and {commits} commits in the last year" if commits is not None else ""
    detail += f"; {contributors} contributors" if contributors is not None else ""
    return make_finding(
        "REPO-DEP-003",
        "medium" if idle_years >= ABANDONED_YEARS else "low",
        f"{name} has had no release for {idle_years:.1f} years{detail}.",
        f"Check whether {name} is still maintained; budget for a fork or replacement if not.",
        location,
        {**evidence, "latest_release": info.latest_release, "idle_years": round(idle_years, 1),
         "commits_last_year": commits, "contributors": contributors},
    )


def _floats_unpinned(dependency: Dependency, resolved_counts: bool) -> bool:
    """A direct runtime range that no lockfile pins to one release."""
    if not (dependency.direct and dependency.spec and dependency.scope != DEVELOPMENT):
        return False
    return not dependency.version or (resolved_counts and dependency.resolved_from_range)


def _years_between(start: str, end: datetime) -> float | None:
    moment = parse_time(start)

    if moment is None:
        return None

    return max((end - moment).days / 365.25, 0.0)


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


class RepositoryScanner:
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
        self.secret_history: bool | None = None
        self.git_history_coverage: dict[str, Any] = {}
        self.mendix_model = mendix_model
        self.fetch = fetch
        self.post = post
        self.github_fetch = github_fetch
        self.today = today or datetime.now(timezone.utc)
        self.supply_chain_policy = load_policy(self.root)
        self.suppressed_supply_chain_findings: list[dict[str, Any]] = []
        self.reachability = ReachabilityIndex(root)
        self._info: dict[tuple[str, str], PackageInfo | None] = {}
        self._activity: dict[str, RepositoryActivity | None] = {}

    def info(self, dependency: Dependency) -> PackageInfo | None:
        key = dependency.key()

        if key not in self._info:
            self._info[key] = package_info(dependency.ecosystem, dependency.name, self.fetch)

        return self._info[key]

    def activity(self, slug: str) -> RepositoryActivity | None:
        if not slug or self.github_fetch is None:
            return None

        if slug not in self._activity:
            self._activity[slug] = repository_activity(slug, self.github_fetch)

        return self._activity[slug]

    def _resolve_range(self, dependency: Dependency) -> None:
        """
        Without a lockfile, a ranged dependency is checked as the newest
        release its range allows: what a fresh install would get.
        """

        if dependency.version or not dependency.spec:
            return

        info = self.info(dependency)

        if info is None:
            return

        version = newest_satisfying(dependency.ecosystem, dependency.spec, list(info.release_dates))

        if version:
            dependency.version = version
            dependency.resolved_from_range = True

    # ------------------------------------------------------------------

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
        reach = self.reachability.status(dependency)
        verdict = licensing.evaluate(info.license if info else "")
        freshness = _freshness(dependency, info)
        activity = self.activity(info.repository) if info else None
        package_url = purl(dependency.ecosystem, dependency.name, dependency.version)
        found = vulnerabilities.get(index, [])
        fix = remediations.get(index)
        record = {
            **dependency.to_dict(),
            "purl": package_url,
            **_license_fields(info, verdict),
            "reachability": reach,
            "upstream": activity.__dict__ if activity else None,
            "freshness": freshness,
            "vulnerabilities": [item.id for item in found],
            "remediation": fix.to_dict() if fix else None,
        }
        vulnerability_findings = self._vulnerability_findings(
            dependency, found, fix, reach, package_url, advisories
        )
        package_findings = list(
            self._package_findings(
                dependency, info, verdict, project_category, freshness, activity
            )
        )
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
        category = licensing.evaluate(repository["license"]).category if repository["license"] else licensing.UNKNOWN
        dependencies, manifest_limitations = discover_dependencies_with_limitations(self.root)
        for dependency in dependencies:
            self._resolve_range(dependency)
        vulnerabilities, remediations, advisory_status = self._lookup_vulnerabilities(dependencies)
        records, findings, advisories = self._collect_dependency_data(
            dependencies, vulnerabilities, remediations, category
        )
        return repository, category, records, findings, advisories, advisory_status, manifest_limitations

    def _analyse_repository(self, findings):
        mendix, mendix_findings = analyse_mendix(self.root, self.mendix_model)
        findings.extend(mendix_findings)
        history_status: dict[str, Any] = {}
        findings.extend(
            code_security_finding(issue)
            for issue in analyse_code_security(self.root, self.secret_history, history_status)
        )
        self.git_history_coverage = history_status
        quality = analyse_quality(self.root)
        quality_findings = [quality_finding(issue) for issue in quality.issues]
        findings.sort(key=lambda item: -int(item["risk"]["score"]))
        quality_findings.sort(key=lambda item: -int(item["risk"]["score"]))
        return mendix, quality, quality_findings

    def _build_report(self, prepared, analysis):
        repository, category, records, findings, advisories, advisory_status, manifest_limitations = prepared
        mendix, quality, quality_findings = analysis
        freshness = self._freshness_summary(records)
        scan = _scan_coverage(mendix, advisory_status, records, repository, manifest_limitations)
        _apply_history_coverage(scan, self.git_history_coverage)
        unsupported, has_supported_analysis = _unsupported_manifest_limitations(self.root)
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
            },
            "freshness": freshness,
            "quality": {
                "metrics": quality.metrics(),
                "hotspots": quality.hotspots(),
                "findings": quality_findings,
            },
            "findings": findings,
            "summary": summarize(findings),
            "health": health_summary(findings, freshness, quality.metrics()),
            "maintainability": quality.maintainability(),
        }
        if mendix:
            report["mendix"] = mendix
        return report

    def run(self, repository: dict[str, Any] | None = None) -> dict[str, Any]:
        prepared = self._prepare_repository(repository)
        analysis = self._analyse_repository(prepared[3])
        return self._build_report(prepared, analysis)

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

    @staticmethod
    def _license_counts(records: list[dict[str, Any]]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for record in records:
            category = record["license_category"]
            if category:
                counts[category] = counts.get(category, 0) + 1
        return counts

    # ------------------------------------------------------------------

    def _vulnerability_findings(self, dependency, found, fix, reach, package_url, advisories):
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

    def _lookalike_findings(
        self, dependency, location, evidence, age_days, downloads
    ):
        squat = typosquat_target(dependency.ecosystem, dependency.name)
        if squat:
            yield _typosquat_finding(
                dependency.name, squat, location, evidence, (age_days, downloads),
                self.supply_chain_policy.new_package_days,
                self.supply_chain_policy.low_adoption_weekly_downloads,
            )
        elif (
            age_days is not None and age_days < self.supply_chain_policy.new_package_days
            and downloads is not None
            and downloads < self.supply_chain_policy.low_adoption_weekly_downloads
        ):
            yield make_finding(
                "REPO-SUP-002",
                "low",
                f"`{dependency.name}` was first published {age_days} days ago and has {downloads} weekly downloads.",
                "Review the package source and maintainer before depending on it; prefer established alternatives.",
                location,
                {**evidence, "age_days": age_days, "weekly_downloads": downloads},
                confidence=TENTATIVE,
            )

    def _registry_status_findings(
        self, dependency, info, freshness, activity, location, evidence
    ):
        name = dependency.name
        runtime = dependency.scope != DEVELOPMENT
        if info.deprecated:
            yield make_finding(
                "REPO-DEP-002",
                "medium",
                f"{name} is deprecated: {info.deprecated}",
                f"Migrate away from {name} to its recommended successor.",
                location,
                {**evidence, "deprecation": info.deprecated},
                confidence=CONFIRMED,
            )

        if activity and activity.archived:
            yield make_finding(
                "REPO-DEP-004",
                "medium",
                f"The upstream repository of {name} ({info.repository}) is archived and read-only.",
                f"Plan a replacement for {name}; archived projects receive no security fixes.",
                location,
                {**evidence, "repository": info.repository},
                confidence=CONFIRMED,
            )

        yield from self._emit_maintenance_findings(
            dependency, info, activity, location, evidence, runtime
        )
        behind = (freshness.get("behind") or {}).get("major", 0)
        if behind >= 2:
            yield make_finding(
                "REPO-DEP-005",
                "low",
                f"{name} {dependency.version} is {behind} major versions behind the latest {freshness['latest']}.",
                f"Plan an upgrade of {name} toward {freshness['latest']}; old major lines stop receiving fixes.",
                location,
                {**evidence, "latest": freshness["latest"], "major_versions_behind": behind, "libyears": freshness.get("libyears")},
                confidence=CONFIRMED,
            )

    def _emit_maintenance_findings(
        self, dependency, info, activity, location, evidence, runtime
    ):
        idle_years = _years_between(info.latest_release, self.today)
        commits = activity.commits_last_year if activity else None
        if (
            not info.deprecated
            and idle_years is not None
            and idle_years >= self.supply_chain_policy.unmaintained_years
            and (commits is None or commits < self.supply_chain_policy.minimum_commits_per_year)
        ):
            yield _unmaintained_finding(dependency.name, info, activity, idle_years, location, evidence)

        maintainers = info.maintainers
        contributors = activity.contributors if activity else None
        observed_count = maintainers if maintainers is not None else contributors
        source = "registry" if maintainers is not None else "upstream repository"
        if runtime and observed_count is not None and observed_count <= 2:
            count_evidence = {
                **evidence,
                "registry_maintainers": maintainers,
                "upstream_contributors": contributors,
                "maintainer_count": observed_count,
                "maintainer_count_source": source,
                "maintainer_concentration_threshold": 2,
            }
            yield make_finding(
                "REPO-DEP-007",
                "informational",
                f"{dependency.name} has only {observed_count} observed maintainer(s) in {source} metadata.",
                "A maintainer base of two or fewer is an operational resilience and account-security signal, not evidence of malicious intent. Review release ownership, independent review and account recovery controls.",
                location,
                count_evidence,
                confidence=CONFIRMED,
            )

    def _package_findings(self, dependency, info, verdict, project_category, freshness, activity):
        name = dependency.name
        location = _location(dependency)
        evidence = {
            "package": name,
            "ecosystem": dependency.ecosystem,
            "version": dependency.version,
            "scope": dependency.scope,
            "observed_at": self.today.isoformat(),
            "metadata_sources": {
                "registry": _registry_source(dependency.ecosystem) if info is not None else None,
                "upstream_repository": "https://api.github.com/repos/" + info.repository if info is not None and activity is not None else None,
            },
            "registry_metadata": {
                "first_release": info.first_release,
                "latest_release": info.latest_release,
                "weekly_downloads": info.weekly_downloads,
                "maintainers": info.maintainers,
            } if info is not None else None,
            "upstream_activity": activity.__dict__ if activity is not None else None,
        }
        runtime = dependency.scope != DEVELOPMENT
        downloads = info.weekly_downloads if info else None
        package_findings = list(self._lookalike_findings(
            dependency, location, evidence, self._age_days(info), downloads
        ))
        if info is not None:
            package_findings.extend(self._registry_status_findings(
                dependency, info, freshness, activity, location, evidence
            ))
        for finding in package_findings:
            rule_id = finding.get("rule_id", "")
            suppression = suppression_for(
                self.supply_chain_policy,
                dependency.ecosystem,
                dependency.name,
                rule_id,
                self.today.date(),
            )
            if suppression:
                self.suppressed_supply_chain_findings.append({
                    "rule_id": rule_id,
                    "package": dependency.name,
                    "ecosystem": dependency.ecosystem,
                    "reason": suppression["reason"],
                    "expires": suppression["expires"],
                    "observed_at": self.today.isoformat(),
                })
                continue
            yield finding

        if _floats_unpinned(dependency, resolved_counts=info is not None):
            yield self._unpinned(dependency, location, evidence)

        if info is None:
            return

        if runtime:
            yield from self._license_findings(dependency, info, verdict, project_category, location, evidence)

    def _age_days(self, info: PackageInfo | None) -> int | None:
        first = parse_time(info.first_release) if info and info.first_release else None
        return (self.today - first).days if first else None

    def _unpinned(self, dependency, location, evidence):
        return make_finding(
            "REPO-DEP-006",
            "informational",
            f"{dependency.name} is declared as `{dependency.spec}` and no lockfile resolves it, so builds may install different releases"
            + (f" (currently {dependency.version})." if dependency.version else "."),
            "Commit a lockfile (or pin exact versions) so builds are reproducible and advisories can be matched.",
            location,
            {**evidence, "spec": dependency.spec},
            confidence=CONFIRMED,
        )

    def _license_findings(self, dependency, info, verdict, project_category, location, evidence):
        name = dependency.name
        detail = {**evidence, "license": info.license, "category": verdict.category, "project_category": project_category}

        if verdict.dual_license_trap:
            yield make_finding(
                "REPO-LIC-005",
                "medium",
                f"{name} is offered as `{info.license}`: the only free option is copyleft, so proprietary use needs a paid licence.",
                f"Obtain a commercial licence for {name} or replace it.",
                location,
                detail,
            )
            return

        if not licensing.conflicts_with_project(verdict.category, project_category):
            return

        rule, severity, text = {
            licensing.STRONG_COPYLEFT: ("REPO-LIC-001", "high", "requires derivative works to be released under the same licence"),
            licensing.NETWORK_COPYLEFT: ("REPO-LIC-002", "high", "requires source disclosure even when the software is only offered over a network"),
            licensing.NON_COMMERCIAL: ("REPO-LIC-003", "high", "restricts commercial use or is proprietary"),
            licensing.UNKNOWN: ("REPO-LIC-004", "low", "could not be identified, so its obligations are unknown"),
            licensing.WEAK_COPYLEFT: ("REPO-LIC-006", "low", "requires modifications to the library itself to be shared"),
        }[verdict.category]

        yield make_finding(
            rule,
            severity,
            f"{name} is licensed `{info.license or 'unspecified'}`, which {text}.",
            f"Have legal review {name}'s licence against how you distribute the product, or replace it with a permissively licensed alternative.",
            location,
            detail,
        )

def _mendix_scan_limitations(projects: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [
        {
            "platform": "Mendix",
            "path": item["path"],
            "reason": item.get("reason", "Model analysis was not completed."),
        }
        for item in projects
        if not item.get("analyzed")
    ]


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


def _unsupported_manifest_limitations(root: Path) -> tuple[list[dict[str, str]], bool]:
    files = list(iter_files(root))
    return _unsupported_manifest_entries(root, files), _has_supported_analysis(root, files)


def _apply_history_coverage(scan: dict[str, Any], history: dict[str, Any] | None) -> None:
    history = history or {"status": "not_applicable"}
    scan["coverage"]["git_history"] = history
    state = str(history.get("status") or "unknown")
    if state in {"completed", "not_applicable", "disabled"}:
        return
    if history.get("timed_out"):
        reason = "Git-history secret scanning exceeded its time limit before all selected commits were analysed."
    elif history.get("shallow_repository"):
        reason = "The checkout is shallow; earlier Git history was not available for secret scanning."
    elif state == "partial":
        reason = f"Git-history secret scanning was limited to {history.get('commit_limit', 0)} commits."
    elif state == "disabled":
        reason = "Git-history secret scanning was disabled; deleted-secret coverage is incomplete."
    else:
        reason = "Git-history secret scanning could not complete."
    scan["limitations"].append({"platform": "Secret history", "path": "", "reason": reason})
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


def _scan_coverage_metrics(
    records: list[dict[str, Any]],
    projects: list[dict[str, Any]],
    mendix_limitations: list[dict[str, str]],
    advisory: dict[str, Any],
    advisory_state: str,
) -> dict[str, Any]:
    versioned = [item for item in records if item.get("version")]
    return {
        "dependencies": len(records),
        "versioned_dependencies": len(versioned),
        "unresolved_dependencies": len(records) - len(versioned),
        "ecosystems": sorted({str(item.get("ecosystem") or "") for item in records if item.get("ecosystem")}),
        "ecosystem_coverage": _ecosystem_coverage(records, advisory_state),
        "mendix_projects": len(projects),
        "mendix_projects_analyzed": len(projects) - len(mendix_limitations),
        "mendix_projects_incomplete": len(mendix_limitations),
        "advisory_source": advisory.get("source", "OSV"),
        "advisory_status": advisory_state,
        "advisory_coverage_complete": advisory_state in {"available", "not_applicable"},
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
            records, projects, mendix_limitations, advisory, advisory_state
        ),
        "provenance": _scan_provenance(metadata),
        "limitations": limitations,
    }

def scan_repository(root: Path, repository: dict[str, Any] | None = None, **options: Any) -> dict[str, Any]:
    secret_history = options.pop("secret_history", None)
    root = Path(root).resolve()
    scanner = RepositoryScanner(root, **options)
    scanner.secret_history = secret_history
    return scanner.run(repository)
