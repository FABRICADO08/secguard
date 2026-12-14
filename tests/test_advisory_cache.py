from datetime import UTC, datetime, timedelta

from backend.repository.dependency import Dependency
from backend.repository.versions import PYPI
from backend.repository.vulnerabilities import find_vulnerabilities
from backend.storage import advisory_cache, db


def _cache_test_setup(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "use_database", lambda: False)
    monkeypatch.setattr(advisory_cache, "CACHE_FILE", tmp_path / "cache.json")


def test_cache_expires_and_supports_invalidation_and_pruning(monkeypatch, tmp_path):
    _cache_test_setup(monkeypatch, tmp_path)
    now = datetime(2026, 12, 14, tzinfo=UTC)
    advisory_cache.set("one", "OSV", {"results": []}, ttl_seconds=60, now=now)
    advisory_cache.set("two", "OSV", {"record": 2}, ttl_seconds=10, now=now)
    assert advisory_cache.get("one", now + timedelta(seconds=30))["data"] == {"results": []}
    assert advisory_cache.get("two", now + timedelta(seconds=11)) is None
    assert advisory_cache.prune(now + timedelta(seconds=11)) == 1
    assert advisory_cache.invalidate("one") == 1
    assert advisory_cache.get("one", now + timedelta(seconds=12)) is None


def test_osv_batch_and_record_cache_are_reused_between_scans(monkeypatch, tmp_path):
    _cache_test_setup(monkeypatch, tmp_path)
    calls = {"post": 0, "fetch": 0}

    def post(_url, payload):
        calls["post"] += 1
        return {"results": [{"vulns": [{"id": "GHSA-jinja"}]} for _ in payload["queries"]]}

    def fetch(_url):
        calls["fetch"] += 1
        return {
            "id": "GHSA-jinja",
            "summary": "A test advisory",
            "published": "2026-01-01T00:00:00Z",
            "modified": "2026-01-02T00:00:00Z",
            "affected": [{
                "package": {"name": "jinja2", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}],
            }],
        }

    dependency = Dependency(name="jinja2", ecosystem=PYPI, version="2.10", manifest="requirements.txt")
    first_status, second_status = {}, {}
    first, _ = find_vulnerabilities([dependency], post=post, fetch=fetch, source_status=first_status, cache_enabled=True)
    second, _ = find_vulnerabilities([dependency], post=post, fetch=fetch, source_status=second_status, cache_enabled=True)
    assert calls == {"post": 1, "fetch": 1}
    assert first[0][0].fetched_at == second[0][0].fetched_at
    assert second_status["cache_hits"] == 2
    assert first_status["cache_misses"] == 2
