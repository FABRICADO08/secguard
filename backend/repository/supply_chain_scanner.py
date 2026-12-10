"""Repository package-risk and registry analysis mixin."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from backend.repository import licenses as licensing
from backend.repository.findings import CONFIRMED, TENTATIVE, make_finding
from backend.repository.manifests import DEVELOPMENT, Dependency
from backend.repository.registry import (
    PackageInfo,
    RepositoryActivity,
    package_info,
    parse_time,
    repository_activity,
)
from backend.repository.supply_chain import (
    registry_source,
    suppression_for,
    typosquat_finding,
    unmaintained_finding,
)
from backend.repository.typosquat import typosquat_target
from backend.repository.versions import newest_satisfying


def _location(dependency: Dependency) -> str:
    return f"{dependency.manifest}:{dependency.line}" if dependency.line else dependency.manifest


def _floats_unpinned(dependency: Dependency, resolved_counts: bool) -> bool:
    if not (dependency.direct and dependency.spec and dependency.scope != DEVELOPMENT):
        return False
    return not dependency.version or (resolved_counts and dependency.resolved_from_range)


def _years_between(start: str, end: datetime) -> float | None:
    moment = parse_time(start)
    if moment is None:
        return None
    return max((end - moment).days / 365.25, 0.0)


class SupplyChainScannerMixin:
    def prefetch_metadata(self, dependencies: list[Dependency]) -> None:
        """Fetch independent package and upstream metadata concurrently."""
        unique = {dependency.key(): dependency for dependency in dependencies}
        if not unique:
            return
        workers = min(8, len(unique))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            list(executor.map(self.info, unique.values()))

        if self.github_fetch is None:
            return
        repositories = sorted({
            info.repository
            for info in self._info.values()
            if info is not None and info.repository
        })
        if repositories:
            with ThreadPoolExecutor(max_workers=min(8, len(repositories))) as executor:
                list(executor.map(self.activity, repositories))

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

    def _lookalike_findings(
        self, dependency, location, evidence, age_days, downloads
    ):
        squat = typosquat_target(dependency.ecosystem, dependency.name)
        if squat:
            yield typosquat_finding(
                dependency, squat, {**evidence, "age_days": age_days, "weekly_downloads": downloads},
                self.supply_chain_policy,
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
            dependency, info, activity, evidence, runtime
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

    def _unmaintained_signal(self, dependency, info, activity, evidence):
        if info.deprecated:
            return None
        idle_years = _years_between(info.latest_release, self.today)
        if idle_years is None or idle_years < self.supply_chain_policy.unmaintained_years:
            return None
        commits = activity.commits_last_year if activity else None
        if commits is not None and commits >= self.supply_chain_policy.minimum_commits_per_year:
            return None
        return unmaintained_finding(
            dependency, info, activity, idle_years, evidence
        )

    def _maintainer_concentration_signal(self, dependency, info, activity, evidence, runtime):
        if not runtime:
            return None
        maintainers = info.maintainers
        # Contributor counts are not publisher/maintainer counts. Only trusted
        # registry metadata can support this narrowly-scoped signal.
        if maintainers != 1:
            return None
        count_evidence = {
            **evidence,
            "registry_maintainers": maintainers,
            "maintainer_count": maintainers,
            "maintainer_count_source": "registry",
            "maintainer_count_threshold": 1,
        }
        return make_finding(
            "REPO-DEP-007",
            "informational",
            f"{dependency.name} has exactly one maintainer account in registry metadata.",
            "A single registry maintainer creates a bus-factor and publisher-account concentration risk. Review release ownership, independent review and account recovery controls; this signal does not imply malicious intent.",
            _location(dependency),
            count_evidence,
            confidence=TENTATIVE,
        )

    def _emit_maintenance_findings(self, dependency, info, activity, evidence, runtime):
        unmaintained = self._unmaintained_signal(
            dependency, info, activity, evidence
        )
        if unmaintained:
            yield unmaintained
        concentration = self._maintainer_concentration_signal(
            dependency, info, activity, evidence, runtime
        )
        if concentration:
            yield concentration

    def _package_evidence(self, dependency, info, activity):
        return {
            "package": dependency.name,
            "ecosystem": dependency.ecosystem,
            "version": dependency.version,
            "scope": dependency.scope,
            "observed_at": self.today.isoformat(),
            "metadata_sources": {
                "registry": registry_source(dependency.ecosystem) if info is not None else None,
                "upstream_repository": (
                    "https://api.github.com/repos/" + info.repository
                    if info is not None and activity is not None else None
                ),
            },
            "registry_metadata": {
                "first_release": info.first_release,
                "latest_release": info.latest_release,
                "weekly_downloads": info.weekly_downloads,
                "maintainers": info.maintainers,
            } if info is not None else None,
            "upstream_activity": activity.__dict__ if activity is not None else None,
        }

    def _apply_supply_chain_suppressions(self, dependency, findings):
        for finding in findings:
            suppression = suppression_for(
                self.supply_chain_policy,
                dependency.ecosystem,
                dependency.name,
                finding.get("rule_id", ""),
                self.today.date(),
            )
            if suppression:
                self.suppressed_supply_chain_findings.append({
                    "rule_id": finding.get("rule_id", ""),
                    "package": dependency.name,
                    "ecosystem": dependency.ecosystem,
                    "reason": suppression["reason"],
                    "expires": suppression["expires"],
                    "observed_at": self.today.isoformat(),
                })
            else:
                yield finding

    def _package_findings(self, dependency, info, verdict, project_category, freshness, activity):
        location = _location(dependency)
        evidence = self._package_evidence(dependency, info, activity)
        runtime = dependency.scope != DEVELOPMENT
        downloads = info.weekly_downloads if info else None
        findings = list(self._lookalike_findings(
            dependency, location, evidence, self._age_days(info), downloads
        ))
        if info is not None:
            findings.extend(self._registry_status_findings(
                dependency, info, freshness, activity, location, evidence
            ))
        yield from self._apply_supply_chain_suppressions(dependency, findings)
        if _floats_unpinned(dependency, resolved_counts=info is not None):
            yield self._unpinned(dependency, location, evidence)
        if info is None:
            return
        if runtime:
            yield from self._license_findings(
                dependency, info, verdict, project_category, location, evidence
            )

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

