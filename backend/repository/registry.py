"""
Package-registry metadata: latest release, release dates, licence,
deprecation, maintainers and adoption.

Every lookup goes through a `Fetcher`, so the scanner can run offline
and tests can substitute recorded responses.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from backend.repository.versions import (
    CARGO,
    GO,
    NPM,
    NUGET,
    PUB,
    PYPI,
    RUBYGEMS,
    compare,
    is_prerelease,
)

Fetcher = Callable[[str], Any]

TIMEOUT = (3, 5)

USER_AGENT = "SecGuard-repository-scanner/1.0"


class HttpFetcher:
    """Bounded, cached JSON GET client safe for concurrent scanner workers."""

    def __init__(self, headers: dict[str, str] | None = None) -> None:
        self.headers = {"User-Agent": USER_AGENT, **(headers or {})}
        self._local = threading.local()
        self._cache_lock = threading.Lock()
        self.cache: dict[str, Any] = {}
        self.session = self._new_session()
        self._local.session = self.session

    def _new_session(self) -> requests.Session:
        session = requests.Session()
        session.headers.update(self.headers)
        retry = Retry(
            total=2,
            connect=2,
            read=2,
            status=2,
            backoff_factor=0.25,
            backoff_max=2,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET"}),
            respect_retry_after_header=False,
        )
        session.mount("https://", HTTPAdapter(max_retries=retry))
        session.mount("http://", HTTPAdapter(max_retries=retry))
        return session

    def __call__(self, url: str) -> Any:
        with self._cache_lock:
            if url in self.cache:
                return self.cache[url]

        session = getattr(self._local, "session", None)
        if session is None:
            session = self._new_session()
            self._local.session = session

        try:
            response = session.get(url, timeout=TIMEOUT)
            data = response.json() if response.status_code == 200 else None
        except (requests.RequestException, ValueError):
            data = None

        with self._cache_lock:
            self.cache[url] = data

        return data

def offline_fetcher(_url: str) -> Any:
    return None


@dataclass
class PackageInfo:
    latest: str = ""
    license: str = ""
    deprecated: str = ""
    maintainers: int | None = None
    weekly_downloads: int | None = None
    first_release: str = ""
    latest_release: str = ""
    release_dates: dict[str, str] = field(default_factory=dict)
    repository: str = ""

    def released(self, version: str) -> str:
        return self.release_dates.get(version, "")

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("release_dates")
        return data


def parse_time(value: str) -> datetime | None:
    if not value:
        return None

    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None

    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _github_repository(url: str) -> str:
    match = re.search(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?]|$)", url or "")

    return f"{match.group(1)}/{match.group(2)}" if match else ""


def _stable_latest(ecosystem: str, versions: list[str], fallback: str) -> str:
    stable = [version for version in versions if not is_prerelease(ecosystem, version)]

    if not stable:
        return fallback

    best = stable[0]

    for version in stable[1:]:
        if compare(ecosystem, version, best) > 0:
            best = version

    return best


def _pypi_release_dates(releases: dict[str, Any]) -> dict[str, str]:
    dates = {}
    for version, files in releases.items():
        uploads = sorted(
            str(item.get("upload_time_iso_8601") or "")
            for item in files or []
            if not item.get("yanked")
        )
        if uploads and uploads[0]:
            dates[version] = uploads[0]
    return dates


def _pypi_license(info: dict[str, Any]) -> str:
    classifiers = info.get("classifiers") or []
    license_text = str(info.get("license_expression") or "")
    if license_text:
        return license_text
    declared = str(info.get("license") or "").strip()
    if 0 < len(declared) <= 80:
        return declared
    return " OR ".join(
        item.rsplit("::", 1)[-1].strip()
        for item in classifiers
        if item.startswith("License ::") and "OSI Approved ::" in item
    )


def _npm_repository(document: dict[str, Any]) -> str:
    repository = document.get("repository") or {}
    value = repository.get("url") if isinstance(repository, dict) else repository
    return _github_repository(str(value))


def _pypi(name: str, fetch: Fetcher) -> PackageInfo | None:
    document = fetch(f"https://pypi.org/pypi/{quote(name)}/json")

    if not isinstance(document, dict):
        return None

    info = document.get("info") or {}

    dates = _pypi_release_dates(document.get("releases") or {})
    classifiers = info.get("classifiers") or []
    license_text = _pypi_license(info)

    downloads = fetch(f"https://pypistats.org/api/packages/{quote(name.lower())}/recent")
    weekly = (downloads.get("data") or {}).get("last_week") if isinstance(downloads, dict) else None
    first_release, latest_release = _release_bounds(dates.values())
    latest = _stable_latest(PYPI, list(dates), str(info.get("version") or ""))

    return PackageInfo(
        latest=latest,
        license=license_text,
        deprecated=(
            "Marked inactive on PyPI"
            if "Development Status :: 7 - Inactive" in classifiers
            else ""
        ),
        maintainers=None,
        weekly_downloads=weekly if isinstance(weekly, int) else None,
        first_release=first_release,
        latest_release=latest_release,
        release_dates=dates,
        repository=_pypi_repository(info),
    )


def _release_bounds(dates: Any) -> tuple[str, str]:
    ordered = sorted(dates)
    return (ordered[0], ordered[-1]) if ordered else ("", "")


def _pypi_repository(info: dict[str, Any]) -> str:
    urls = [*(info.get("project_urls") or {}).values(), info.get("home_page") or ""]
    candidates = (_github_repository(str(url)) for url in urls)
    return next((repository for repository in candidates if repository), "")


def _npm_license(manifest: dict[str, Any], document: dict[str, Any]) -> str:
    value = manifest.get("license") or document.get("license") or ""
    if isinstance(value, dict):
        value = value.get("type") or ""
    return str(value)


def _npm(name: str, fetch: Fetcher) -> PackageInfo | None:
    document = fetch(f"https://registry.npmjs.org/{quote(name, safe='@').replace('/', '%2F')}")

    if not isinstance(document, dict) or "versions" not in document:
        return None

    times = _npm_release_times(document)
    latest = str((document.get("dist-tags") or {}).get("latest") or "")
    manifest = (document.get("versions") or {}).get(latest) or {}
    downloads = fetch(f"https://api.npmjs.org/downloads/point/last-week/{name}")
    first_release, latest_release = _release_bounds(times.values())

    return PackageInfo(
        latest=latest,
        weekly_downloads=downloads.get("downloads") if isinstance(downloads, dict) else None,
        first_release=str((document.get("time") or {}).get("created") or first_release),
        latest_release=times.get(latest, latest_release),
        release_dates=times,
        **_npm_manifest_fields(document, manifest),
    )


def _npm_manifest_fields(document: dict[str, Any], manifest: dict[str, Any]) -> dict[str, Any]:
    return {
        "license": _npm_license(manifest, document),
        "deprecated": str(manifest.get("deprecated") or ""),
        "maintainers": len(document.get("maintainers") or []) or None,
        "repository": _npm_repository(document),
    }


def _npm_release_times(document: dict[str, Any]) -> dict[str, str]:
    return {
        key: str(value)
        for key, value in (document.get("time") or {}).items()
        if key not in {"created", "modified"}
    }


def _go(name: str, fetch: Fetcher) -> PackageInfo | None:
    escaped = re.sub(r"[A-Z]", lambda match: "!" + match.group(0).lower(), name)

    document = fetch(f"https://proxy.golang.org/{escaped}/@latest")

    if not isinstance(document, dict):
        return None

    return PackageInfo(
        latest=str(document.get("Version") or ""),
        latest_release=str(document.get("Time") or ""),
        repository=_github_repository("https://" + name),
    )


def _rubygems(name: str, fetch: Fetcher) -> PackageInfo | None:
    document = fetch(f"https://rubygems.org/api/v1/gems/{quote(name)}.json")

    if not isinstance(document, dict):
        return None

    return PackageInfo(
        latest=str(document.get("version") or ""),
        license=" OR ".join(document.get("licenses") or []),
        latest_release=str(document.get("version_created_at") or ""),
        weekly_downloads=None,
        repository=_github_repository(str(document.get("source_code_uri") or "")),
    )


def _nuget(name: str, fetch: Fetcher) -> PackageInfo | None:
    document = fetch(f"https://api.nuget.org/v3-flatcontainer/{quote(name.lower())}/index.json")
    listed = document.get("versions") if isinstance(document, dict) else None
    versions = [str(version) for version in listed or []]

    if not versions:
        return None

    return PackageInfo(
        latest=_stable_latest(NUGET, versions, versions[-1]),
        release_dates=dict.fromkeys(versions, ""),
    )


def _crate_releases(document: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    versions = [item for item in document.get("versions") or [] if isinstance(item, dict) and item.get("num")]

    return (
        {str(item["num"]): str(item.get("created_at") or "") for item in versions},
        {str(item["num"]): str(item.get("license") or "") for item in versions},
    )


def _crates(name: str, fetch: Fetcher) -> PackageInfo | None:
    document = fetch(f"https://crates.io/api/v1/crates/{quote(name)}")

    if not isinstance(document, dict) or not isinstance(document.get("crate"), dict):
        return None

    crate = document["crate"]
    dates, licenses = _crate_releases(document)
    latest = str(crate.get("max_stable_version") or crate.get("max_version") or "")

    return PackageInfo(
        latest=latest,
        license=licenses.get(latest, ""),
        first_release=str(crate.get("created_at") or ""),
        latest_release=dates.get(latest, ""),
        release_dates=dates,
        repository=_github_repository(str(crate.get("repository") or "")),
    )


def _pub_releases(document: dict[str, Any]) -> dict[str, str]:
    return {
        str(item["version"]): str(item.get("published") or "")
        for item in document.get("versions") or []
        if isinstance(item, dict) and item.get("version")
    }


def _pub_repository(latest: dict[str, Any]) -> str:
    pubspec = latest.get("pubspec")

    if not isinstance(pubspec, dict):
        return ""

    return _github_repository(str(pubspec.get("repository") or pubspec.get("homepage") or ""))


def _pub(name: str, fetch: Fetcher) -> PackageInfo | None:
    document = fetch(f"https://pub.dev/api/packages/{quote(name)}")

    if not isinstance(document, dict) or not isinstance(document.get("latest"), dict):
        return None

    latest = document["latest"]
    dates = _pub_releases(document)

    return PackageInfo(
        latest=str(latest.get("version") or ""),
        deprecated="Discontinued on pub.dev" if document.get("isDiscontinued") else "",
        first_release=min((date for date in dates.values() if date), default=""),
        latest_release=str(latest.get("published") or ""),
        release_dates=dates,
        repository=_pub_repository(latest),
    )


LOOKUPS = {PYPI: _pypi, NPM: _npm, GO: _go, RUBYGEMS: _rubygems, NUGET: _nuget, CARGO: _crates, PUB: _pub}


def package_info(ecosystem: str, name: str, fetch: Fetcher) -> PackageInfo | None:
    lookup = LOOKUPS.get(ecosystem)

    return lookup(name, fetch) if lookup else None


@dataclass
class RepositoryActivity:
    archived: bool = False
    pushed_at: str = ""
    commits_last_year: int | None = None
    contributors: int | None = None


def repository_activity(slug: str, fetch: Fetcher) -> RepositoryActivity | None:
    """Upstream activity from the GitHub API; needs a token to be useful at scale."""

    if not slug:
        return None

    document = fetch(f"https://api.github.com/repos/{slug}")

    if not isinstance(document, dict) or "archived" not in document:
        return None

    since = datetime.now(timezone.utc).replace(microsecond=0)
    since = since.replace(year=since.year - 1).isoformat().replace("+00:00", "Z")

    commits = fetch(f"https://api.github.com/repos/{slug}/commits?since={since}&per_page=100")

    contributors = fetch(f"https://api.github.com/repos/{slug}/contributors?per_page=100")

    return RepositoryActivity(
        archived=bool(document.get("archived")),
        pushed_at=str(document.get("pushed_at") or ""),
        commits_last_year=len(commits) if isinstance(commits, list) else None,
        contributors=len(contributors) if isinstance(contributors, list) else None,
    )
