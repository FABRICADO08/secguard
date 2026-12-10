"""Performance and bounded-network contracts for repository metadata scans."""

from backend.repository import supply_chain_scanner
from backend.repository.dependency import Dependency
from backend.repository.registry import HttpFetcher, PackageInfo
from backend.repository.scanner import RepositoryScanner


def test_registry_fetcher_uses_bounded_transient_get_retries():
    fetcher = HttpFetcher()
    retry = fetcher.session.get_adapter("https://").max_retries
    assert retry.total == 2
    assert retry.connect == 2 and retry.read == 2 and retry.status == 2
    assert retry.backoff_max == 2
    assert retry.status_forcelist == (429, 500, 502, 503, 504)
    assert retry.allowed_methods == frozenset({"GET"})
    assert retry.respect_retry_after_header is False


def test_registry_fetcher_uses_separate_sessions_for_parallel_workers(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Lock

    fetcher = HttpFetcher()
    barrier = Barrier(2)
    lock = Lock()
    sessions = []
    calls = []

    class Response:
        status_code = 200

        def json(self):
            return {"ok": True}

    class Session:
        def get(self, url, timeout):
            barrier.wait(timeout=2)
            with lock:
                calls.append((url, timeout))
            return Response()

    def new_session():
        session = Session()
        with lock:
            sessions.append(session)
        return session

    monkeypatch.setattr(fetcher, "_new_session", new_session)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(fetcher, ("https://one.example", "https://two.example")))

    assert results == [{"ok": True}, {"ok": True}]
    assert len(sessions) == 2
    assert {timeout for _, timeout in calls} == {(3, 5)}
    assert fetcher("https://one.example") == {"ok": True}
    assert len(calls) == 2


def test_metadata_prefetch_deduplicates_registry_and_upstream_lookups(tmp_path, monkeypatch):
    from threading import Barrier

    registry_calls = []
    activity_calls = []
    both_started = Barrier(2)

    def fake_package_info(ecosystem, name, fetch):
        registry_calls.append((ecosystem, name))
        both_started.wait(timeout=2)
        return PackageInfo(repository="acme/shared")

    scanner = RepositoryScanner(tmp_path, fetch=lambda _url: None, github_fetch=lambda _url: None)
    monkeypatch.setattr(supply_chain_scanner, "package_info", fake_package_info)
    monkeypatch.setattr(
        scanner,
        "activity",
        lambda slug: activity_calls.append(slug),
    )
    dependencies = [
        Dependency(name="alpha", ecosystem="npm"),
        Dependency(name="beta", ecosystem="pypi"),
        Dependency(name="alpha", ecosystem="npm"),
    ]

    scanner.prefetch_metadata(dependencies)

    assert sorted(registry_calls) == [("npm", "alpha"), ("pypi", "beta")]
    assert activity_calls == ["acme/shared"]


