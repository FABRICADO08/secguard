"""
Known vulnerabilities for resolved dependencies, from the OSV database
(https://osv.dev), and the smallest upgrade that clears them.
"""

from __future__ import annotations

import functools
import logging
import math
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from backend.repository.manifests import Dependency, normalize_package
from backend.storage import advisory_cache
from backend.repository.versions import compare, is_breaking_upgrade

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"

BATCH_SIZE = 500
log = logging.getLogger(__name__)


def _cache_get(key: str, source_status: dict[str, Any]):
    try:
        return advisory_cache.get(key)
    except Exception as error:
        source_status["cache_errors"] += 1
        log.warning("OSV cache read failed (%s); continuing with source lookup", type(error).__name__)
        return None


def _cache_set(key: str, data: Any, ttl_seconds: int, source_status: dict[str, Any]) -> None:
    try:
        advisory_cache.set(key, "OSV", data, ttl_seconds=ttl_seconds)
    except Exception as error:
        source_status["cache_errors"] += 1
        log.warning("OSV cache write failed (%s); scan continues without cache", type(error).__name__)

Poster = Callable[[str, dict[str, Any]], Any]
Fetcher = Callable[[str], Any]


_OSV_SESSION = requests.Session()
_OSV_RETRY = Retry(
    total=2,
    connect=2,
    read=2,
    status=2,
    backoff_factor=0.25,
    backoff_max=2,
    status_forcelist=(429, 500, 502, 503, 504),
    allowed_methods=frozenset({"GET", "POST"}),
    respect_retry_after_header=False,
)
_OSV_ADAPTER = HTTPAdapter(max_retries=_OSV_RETRY)
_OSV_SESSION.mount("https://", _OSV_ADAPTER)
_OSV_SESSION.mount("http://", _OSV_ADAPTER)


def http_poster(url: str, payload: dict[str, Any]) -> Any:
    try:
        response = _OSV_SESSION.post(url, json=payload, timeout=(3, 10))
        return response.json() if response.status_code == 200 else None
    except (requests.RequestException, ValueError):
        return None


@dataclass
class Vulnerability:
    id: str
    package: str
    ecosystem: str
    version: str
    summary: str = ""
    severity: str = "medium"
    cvss: float | None = None
    aliases: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    minimum_fix: str = ""
    references: list[str] = field(default_factory=list)
    source: str = "OSV"
    source_url: str = ""
    source_published_at: str = ""
    source_modified_at: str = ""
    fetched_at: str = ""
    range_types: list[str] = field(default_factory=list)
    unsupported_range_types: list[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"https://osv.dev/vulnerability/{self.id}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["url"] = self.url
        return data


# ------------------------------------------------------------- CVSS v3.x

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _round_up(value: float) -> float:
    integer = round(value * 100000)

    if integer % 10000 == 0:
        return integer / 100000.0

    return (math.floor(integer / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """Base score of a CVSS v3.0/v3.1 vector, per the FIRST specification."""

    if not vector.startswith("CVSS:3"):
        return None

    try:
        metrics = dict(part.split(":", 1) for part in vector.split("/")[1:])

        changed = metrics["S"] == "C"

        privileges = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[metrics["PR"]]

        impact_base = 1 - (
            (1 - _WEIGHTS["C"][metrics["C"]])
            * (1 - _WEIGHTS["I"][metrics["I"]])
            * (1 - _WEIGHTS["A"][metrics["A"]])
        )

        exploitability = (
            8.22
            * _WEIGHTS["AV"][metrics["AV"]]
            * _WEIGHTS["AC"][metrics["AC"]]
            * privileges
            * _WEIGHTS["UI"][metrics["UI"]]
        )
    except (KeyError, ValueError):
        return None

    if changed:
        impact = 7.52 * (impact_base - 0.029) - 3.25 * (impact_base - 0.02) ** 15
    else:
        impact = 6.42 * impact_base

    if impact <= 0:
        return 0.0

    if changed:
        return _round_up(min(1.08 * (impact + exploitability), 10))

    return _round_up(min(impact + exploitability, 10))


def severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


_GHSA_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


# ---------------------------------------------------------- range logic


def _ranges_for(record: dict[str, Any], dependency: Dependency) -> list[list[dict[str, str]]]:
    wanted = normalize_package(dependency.ecosystem, dependency.name)
    ranges = []

    for affected in record.get("affected") or []:
        if not _affected_package_matches(affected, dependency, wanted):
            continue
        ranges.extend(_supported_ranges(affected))

    return ranges


def _supported_ranges(affected: dict[str, Any]) -> list[list[dict[str, str]]]:
    return [
        list(entry.get("events") or [])
        for entry in affected.get("ranges") or []
        if entry.get("type") in ("ECOSYSTEM", "SEMVER")
    ]


def _affected_package_matches(
    affected: dict[str, Any],
    dependency: Dependency,
    wanted: str,
) -> bool:
    package = affected.get("package") or {}
    if package.get("ecosystem", "").split(":")[0] != dependency.ecosystem:
        return False

    name = normalize_package(dependency.ecosystem, str(package.get("name") or ""))
    return name == wanted


def _affected_by(ranges: list[list[dict[str, str]]], ecosystem: str, version: str) -> bool:
    for events in ranges:
        if _events_affect_version(events, ecosystem, version):
            return True

    return False


def _events_affect_version(
    events: list[dict[str, str]],
    ecosystem: str,
    version: str,
) -> bool:
    introduced = None

    for event in events:
        if "introduced" in event:
            introduced = event["introduced"]
        elif introduced is not None and (
            "fixed" in event or "last_affected" in event
        ):
            if _bounded_range_affects(introduced, event, ecosystem, version):
                return True
            introduced = None

    return introduced is not None and (
        introduced == "0" or compare(ecosystem, version, introduced) >= 0
    )


def _bounded_range_affects(
    introduced: str,
    event: dict[str, str],
    ecosystem: str,
    version: str,
) -> bool:
    upper = event.get("fixed") or event.get("last_affected")
    lower_matches = introduced == "0" or compare(ecosystem, version, introduced) >= 0
    upper_comparison = compare(ecosystem, version, upper)
    upper_matches = (
        upper_comparison <= 0
        if "last_affected" in event
        else upper_comparison < 0
    )
    return lower_matches and upper_matches


def _fixed_versions(ranges: list[list[dict[str, str]]]) -> list[str]:
    return sorted({event["fixed"] for events in ranges for event in events if event.get("fixed")})


def _sorted(ecosystem: str, versions: list[str]) -> list[str]:
    return sorted(versions, key=functools.cmp_to_key(lambda a, b: compare(ecosystem, a, b)))


def _range_types(record: dict[str, Any], dependency: Dependency) -> tuple[list[str], list[str]]:
    wanted = normalize_package(dependency.ecosystem, dependency.name)
    types = set()
    for affected in record.get("affected") or []:
        if not _affected_package_matches(affected, dependency, wanted):
            continue
        types.update(
            str(item.get("type") or "").upper()
            for item in affected.get("ranges") or []
            if item.get("type")
        )
    supported = {"ECOSYSTEM", "SEMVER"}
    all_types = sorted(types)
    return all_types, sorted(types - supported)


def _parse(record: dict[str, Any], dependency: Dependency) -> Vulnerability | None:
    if record.get("withdrawn"):
        return None

    ranges = _ranges_for(record, dependency)
    fixed, later = _fixed_and_later(ranges, dependency)
    database = record.get("database_specific") or {}
    cvss = _cvss_score(record)
    severity = _vulnerability_severity(database, cvss)
    range_types, unsupported_range_types = _range_types(record, dependency)

    return Vulnerability(
        id=str(record.get("id")),
        package=dependency.name,
        ecosystem=dependency.ecosystem,
        version=dependency.version,
        summary=str(record.get("summary") or record.get("details") or "")[:300],
        severity=severity,
        cvss=cvss,
        aliases=list(record.get("aliases") or []),
        cwes=list(database.get("cwe_ids") or []),
        fixed=fixed,
        minimum_fix=_minimum_fix(later),
        references=_reference_urls(record),
        source="OSV",
        source_url=f"{OSV_VULN}{record.get('id')}",
        source_published_at=str(record.get("published") or ""),
        source_modified_at=str(record.get("modified") or ""),
        fetched_at=str(record.get("_secguard_fetched_at") or datetime.now(timezone.utc).isoformat()),
        range_types=range_types,
        unsupported_range_types=unsupported_range_types,
    )


def _fixed_and_later(
    ranges: list[list[dict[str, str]]],
    dependency: Dependency,
) -> tuple[list[str], list[str]]:
    fixed = _sorted(dependency.ecosystem, _fixed_versions(ranges))
    later = [
        version
        for version in fixed
        if compare(dependency.ecosystem, version, dependency.version) > 0
    ]
    return fixed, later


def _minimum_fix(later: list[str]) -> str:
    return later[0] if later else ""


def _reference_urls(record: dict[str, Any]) -> list[str]:
    return [
        str(item.get("url"))
        for item in (record.get("references") or [])[:5]
        if item.get("url")
    ]


def _cvss_score(record: dict[str, Any]) -> float | None:
    for entry in record.get("severity") or []:
        if entry.get("type") == "CVSS_V3":
            return cvss3_base_score(str(entry.get("score") or ""))
    return None


def _vulnerability_severity(database: dict[str, Any], cvss: float | None) -> str:
    severity = _GHSA_SEVERITY.get(str(database.get("severity") or "").upper())
    if severity:
        return severity
    return severity_from_cvss(cvss) if cvss is not None else "medium"


@dataclass
class Remediation:
    """The smallest single upgrade that clears every known advisory."""

    target: str = ""
    breaking: bool = False
    non_breaking_target: str = ""
    resolves_all: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def remediation(
    dependency: Dependency,
    vulnerabilities: list[Vulnerability],
    ranges: dict[str, list[list[dict[str, str]]]],
) -> Remediation:
    ecosystem = dependency.ecosystem

    candidates = _sorted(
        ecosystem,
        sorted(
            {
                version
                for vulnerability in vulnerabilities
                for version in vulnerability.fixed
                if compare(ecosystem, version, dependency.version) > 0
            }
        ),
    )

    def clears(version: str) -> bool:
        return not any(_affected_by(ranges[item.id], ecosystem, version) for item in vulnerabilities)

    target = next((version for version in candidates if clears(version)), "")

    non_breaking = next(
        (
            version
            for version in candidates
            if not is_breaking_upgrade(ecosystem, dependency.version, version) and clears(version)
        ),
        "",
    )

    return Remediation(
        target=target,
        breaking=bool(target) and is_breaking_upgrade(ecosystem, dependency.version, target),
        non_breaking_target=non_breaking,
        resolves_all=bool(target),
    )


def _osv_query(dependency: Dependency) -> dict[str, Any]:
    return {
        "package": {"name": dependency.name, "ecosystem": dependency.ecosystem},
        "version": dependency.version,
    }


def _result_ids(result: dict[str, Any] | None) -> list[str]:
    return [str(item.get("id")) for item in (result or {}).get("vulns") or [] if item.get("id")]


def _post_osv_batch(post, chunk, source_status, cache_enabled):
    payload = {"queries": [_osv_query(dependency) for _, dependency in chunk]}
    key = advisory_cache.cache_key("osv-batch", payload)
    if cache_enabled:
        cached = _cache_get(key, source_status)
        if cached:
            source_status["cache_hits"] += 1
            return cached["data"]
        source_status["cache_misses"] += 1
    try:
        response = post(OSV_BATCH, payload)
    except Exception:
        return None
    results = response.get("results") if isinstance(response, dict) else None
    if cache_enabled and isinstance(results, list) and len(results) == len(chunk):
        _cache_set(key, response, 21600, source_status)
    return response


def _valid_batch_results(
    response: Any,
    expected: int,
    source_status: dict[str, Any],
) -> list[Any]:
    results = response.get("results") if isinstance(response, dict) else None
    if not isinstance(results, list):
        source_status["failed_batches"] += 1
        return []
    source_status["successful_batches"] += 1
    if len(results) < expected:
        source_status["failed_batches"] += 1
    return results


def _store_batch_ids(
    chunk: list[tuple[int, Dependency]],
    results: list[Any],
    identifiers: dict[int, list[str]],
    source_status: dict[str, Any],
) -> None:
    for (index, _), result in zip(chunk, results):
        ids = _result_ids(result)
        if ids:
            identifiers[index] = ids
            source_status["returned_advisories"] += len(ids)


def _query_vulnerability_ids(
    dependencies: list[Dependency],
    post: Poster,
    source_status: dict[str, Any],
    cache_enabled: bool = False,
) -> dict[int, list[str]]:
    checkable = [
        (index, dependency)
        for index, dependency in enumerate(dependencies)
        if dependency.version
    ]
    source_status["query_count"] = len(checkable)
    source_status["batch_count"] = math.ceil(len(checkable) / BATCH_SIZE)
    identifiers: dict[int, list[str]] = {}
    for start in range(0, len(checkable), BATCH_SIZE):
        chunk = checkable[start:start + BATCH_SIZE]
        response = _post_osv_batch(post, chunk, source_status, cache_enabled)
        results = _valid_batch_results(response, len(chunk), source_status)
        _store_batch_ids(chunk, results, identifiers, source_status)
    return identifiers

def _update_latest_modified(record: dict[str, Any], source_status: dict[str, Any]) -> None:
    modified = str(record.get("modified") or record.get("published") or "")
    latest = str(source_status.get("latest_record_modified_at") or "")
    if modified > latest:
        source_status["latest_record_modified_at"] = modified


def _load_osv_record(
    identifier: str,
    records: dict[str, dict[str, Any]],
    fetch: Fetcher,
    source_status: dict[str, Any],
    cache_enabled: bool = False,
) -> dict[str, Any]:
    if identifier in records:
        return records[identifier]
    key = advisory_cache.cache_key("osv-record", identifier)
    if cache_enabled:
        cached = _cache_get(key, source_status)
        if cached:
            source_status["cache_hits"] += 1
            record = dict(cached["data"])
            record["_secguard_fetched_at"] = record.get("_secguard_fetched_at") or cached["fetched_at"]
            _update_latest_modified(record, source_status)
            records[identifier] = record
            return record
        source_status["cache_misses"] += 1
    try:
        record = fetch(OSV_VULN + identifier)
    except Exception:
        record = None
    if not isinstance(record, dict) or not record.get("id"):
        source_status["failed_records"] += 1
        records[identifier] = {}
        return {}
    fetched_at = datetime.now(timezone.utc).isoformat()
    record = {**record, "_secguard_fetched_at": fetched_at}
    if cache_enabled:
        _cache_set(key, record, 86400, source_status)
    records[identifier] = record
    source_status["fetched_records"] += 1
    _update_latest_modified(record, source_status)
    return record


def _append_unique_advisory(
    record: dict[str, Any],
    dependency: Dependency,
    seen: set[str],
    parsed: list[Vulnerability],
    ranges: dict[str, list[list[dict[str, str]]]],
    source_status: dict[str, Any],
) -> None:
    vulnerability = _parse(record, dependency)
    if vulnerability is None:
        return
    names = {vulnerability.id, *vulnerability.aliases}
    if names & seen:
        seen.update(names)
        return
    seen.update(names)
    parsed.append(vulnerability)
    ranges[vulnerability.id] = _ranges_for(record, dependency)
    if vulnerability.unsupported_range_types:
        source_status["unsupported_range_records"] += 1


def _resolve_dependency_vulnerabilities(
    dependency: Dependency,
    identifiers: list[str],
    records: dict[str, dict[str, Any]],
    fetch: Fetcher,
    source_status: dict[str, Any],
    cache_enabled: bool = False,
) -> tuple[list[Vulnerability], Remediation | None]:
    parsed: list[Vulnerability] = []
    ranges: dict[str, list[list[dict[str, str]]]] = {}
    seen: set[str] = set()
    ordered = sorted(identifiers, key=lambda value: (not value.startswith("GHSA-"), value))
    for identifier in ordered:
        if identifier in seen:
            continue
        record = _load_osv_record(identifier, records, fetch, source_status, cache_enabled)
        if record:
            _append_unique_advisory(record, dependency, seen, parsed, ranges, source_status)
    source_status["matched_advisories"] += len(parsed)
    fix = remediation(dependency, parsed, ranges) if parsed else None
    return parsed, fix

def _new_source_status() -> dict[str, Any]:
    return {
        "source": "OSV",
        "status": "not_applicable",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "query_count": 0,
        "batch_count": 0,
        "successful_batches": 0,
        "failed_batches": 0,
        "returned_advisories": 0,
        "fetched_records": 0,
        "failed_records": 0,
        "matched_advisories": 0,
        "unsupported_range_records": 0,
        "latest_record_modified_at": "",
        "cache_hits": 0,
        "cache_misses": 0,
        "cache_errors": 0,
    }


def _resolve_all_dependencies(
    dependencies: list[Dependency],
    identifiers: dict[int, list[str]],
    fetch: Fetcher,
    source_status: dict[str, Any],
    cache_enabled: bool = False,
) -> tuple[dict[int, list[Vulnerability]], dict[int, Remediation]]:
    records: dict[str, dict[str, Any]] = {}
    found: dict[int, list[Vulnerability]] = {}
    remediations: dict[int, Remediation] = {}
    for index, ids in identifiers.items():
        parsed, fix = _resolve_dependency_vulnerabilities(
            dependencies[index], ids, records, fetch, source_status, cache_enabled
        )
        if parsed and fix is not None:
            found[index] = parsed
            remediations[index] = fix
    return found, remediations


def _coverage_status(source_status: dict[str, Any]) -> str:
    incomplete = (
        source_status["failed_batches"]
        or source_status["failed_records"]
        or source_status["unsupported_range_records"]
    )
    if not incomplete:
        return "available"
    if source_status["successful_batches"] or source_status["fetched_records"]:
        return "partial"
    return "unavailable"


def find_vulnerabilities(
    dependencies: list[Dependency],
    post: Poster | None = http_poster,
    fetch: Fetcher | None = None,
    source_status: dict[str, Any] | None = None,
    cache_enabled: bool | None = None,
) -> tuple[dict[int, list[Vulnerability]], dict[int, Remediation]]:
    """Return advisories and fixes while exposing source availability metadata."""
    status = source_status if source_status is not None else {}
    status.update(_new_source_status())
    if post is None:
        status["status"] = "disabled"
        return {}, {}
    checkable = any(dependency.version for dependency in dependencies)
    if not checkable:
        return {}, {}
    fetcher = fetch or (lambda url: _get(url))
    use_cache = (post is http_poster and fetch is None) if cache_enabled is None else cache_enabled
    if use_cache:
        try:
            advisory_cache.prune()
        except Exception as error:
            status["cache_errors"] += 1
            log.warning("OSV cache cleanup failed (%s); scan continues", type(error).__name__)
    identifiers = _query_vulnerability_ids(dependencies, post, status, use_cache)
    found, remediations = _resolve_all_dependencies(dependencies, identifiers, fetcher, status, use_cache)
    status["status"] = _coverage_status(status)
    return found, remediations

def _get(url: str) -> Any:
    try:
        response = requests.get(url, timeout=30)
        return response.json() if response.status_code == 200 else None
    except (requests.RequestException, ValueError):
        return None
