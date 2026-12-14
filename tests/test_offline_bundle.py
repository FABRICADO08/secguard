"""Offline metadata bundle integrity, freshness and no-network behaviour tests."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from backend.repository.__main__ import main
from backend.repository.offline_bundle import (
    OfflineBundleError,
    OfflineSnapshot,
    RecordingSnapshot,
    build_bundle,
    response_key,
)


def _bundle(*, generated_at=None, get=None, post=None):
    return build_bundle(
        generated_at=generated_at or datetime.now(timezone.utc).isoformat(),
        source="test fixture",
        get_responses=get or {},
        post_responses=post or {},
    )


def test_checksum_verified_bundle_serves_get_and_post_without_network(tmp_path):
    url = "https://registry.example/package"
    payload = {"queries": [{"package": {"name": "demo", "ecosystem": "npm"}, "version": "1.0.0"}]}
    get_response = {"versions": {"1.0.0": {}}}
    post_response = {"results": [{"vulns": []}]}
    document = _bundle(
        get={url: get_response},
        post={response_key("https://api.osv.dev/v1/querybatch", payload): post_response},
    )
    path = tmp_path / "metadata.json"
    path.write_text(json.dumps(document), encoding="utf-8")

    snapshot = OfflineSnapshot.load(path)
    assert snapshot(url) == get_response
    assert snapshot.post("https://api.osv.dev/v1/querybatch", payload) == post_response
    assert snapshot.coverage()["get_responses_used"] == 1
    assert snapshot.coverage()["post_responses_used"] == 1
    assert snapshot.coverage()["missing_get_responses"] == 0
    assert snapshot.coverage()["missing_post_responses"] == 0


def test_modified_bundle_is_rejected():
    document = _bundle(get={"https://registry.example/pkg": {"version": "1.0"}})
    document["get"]["https://registry.example/pkg"]["version"] = "9.9"
    with pytest.raises(OfflineBundleError, match="checksum"):
        OfflineSnapshot(document)


def test_stale_bundle_is_accepted_but_explicitly_marked_stale():
    generated = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    snapshot = OfflineSnapshot(_bundle(generated_at=generated), max_age_days=30)
    assert snapshot.stale
    assert snapshot.coverage()["status"] == "stale"


def test_future_bundle_timestamp_is_rejected():
    generated = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    with pytest.raises(OfflineBundleError, match="future"):
        OfflineSnapshot(_bundle(generated_at=generated))


def test_missing_responses_are_counted_and_never_fetched_from_network():
    snapshot = OfflineSnapshot(_bundle())
    assert snapshot("https://registry.example/missing") is None
    assert snapshot.post("https://api.osv.dev/v1/querybatch", {"queries": []}) is None
    coverage = snapshot.coverage()
    assert coverage["missing_get_responses"] == 1
    assert coverage["missing_post_responses"] == 1


def test_recording_snapshot_exports_only_successful_responses(tmp_path):
    def fetch(url):
        return {"url": url}

    def post(url, payload):
        return {"accepted": True}

    recorder = RecordingSnapshot(fetch, post)
    assert recorder("https://registry.example/demo") == {"url": "https://registry.example/demo"}
    payload = {"queries": []}
    assert recorder.post("https://api.osv.dev/v1/querybatch", payload) == {"accepted": True}

    output = tmp_path / "refreshed.json"
    recorder.write(output, "approved staging mirror")
    loaded = OfflineSnapshot.load(output)
    assert loaded("https://registry.example/demo") == {"url": "https://registry.example/demo"}
    assert loaded.post("https://api.osv.dev/v1/querybatch", payload) == {"accepted": True}



def test_cli_offline_bundle_marks_missing_dependency_metadata_partial(tmp_path, monkeypatch):
    import requests

    root = tmp_path / "repo"
    root.mkdir()
    (root / "requirements.txt").write_text("demo-package==1.2.3\n", encoding="utf-8")
    bundle = tmp_path / "offline.json"
    bundle.write_text(json.dumps(_bundle()), encoding="utf-8")
    output = tmp_path / "report.json"

    def unexpected_network(*args, **kwargs):
        raise AssertionError("offline mode attempted an external network request")

    monkeypatch.setattr(requests.sessions.Session, "request", unexpected_network)
    monkeypatch.setattr(requests, "get", unexpected_network)
    monkeypatch.setattr(requests, "post", unexpected_network)

    result = main([
        "scan", str(root),
        "--offline-bundle", str(bundle),
        "--output", str(output),
    ])
    report = json.loads(output.read_text(encoding="utf-8"))
    coverage = report["scan"]["coverage"]["offline_snapshot"]

    assert result == 0
    assert report["scan"]["status"] == "partial"
    assert coverage["missing_get_responses"] >= 1
    assert coverage["missing_post_responses"] >= 1
    assert any(item["platform"] == "Offline metadata" for item in report["scan"]["limitations"])
