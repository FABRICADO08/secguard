from __future__ import annotations

from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
import shutil
import threading

import pytest

from backend.repository.ingest import InvalidReportError, application_from_report
from backend.repository.registry import offline_fetcher
from backend.repository.sarif import to_sarif
from backend.repository.sbom import cyclonedx, spdx
from backend.repository.vulnerabilities import http_poster
from backend.repository.scanner import scan_repository as _scan_repository


def scan_repository(*args, **kwargs):
    # These synthetic fixtures have no Git history; explicitly request history
    # analysis so the test asserts the intended scanner result, not an opt-out.
    kwargs.setdefault("secret_history", True)
    return _scan_repository(*args, **kwargs)


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "repositories"


def _copy_fixture(tmp_path, name):
    destination = tmp_path / name
    shutil.copytree(FIXTURES / name, destination)
    return destination


def _osv_empty(_url, payload):
    return {"results": [{"vulns": []} for _ in payload["queries"]]}


def _metadata(name: str, trigger: str = "workflow_dispatch") -> dict[str, str]:
    return {
        "name": name,
        "provider": "github",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "ref": "refs/heads/main",
        "trigger": trigger,
    }


@pytest.mark.parametrize(
    ("fixture", "expected_ecosystem"),
    [
        ("python-flask", "PyPI"),
        ("node-api", "npm"),
    ],
)
def test_realistic_repository_fixtures_produce_complete_reports(fixture, expected_ecosystem, tmp_path):
    root = _copy_fixture(tmp_path, fixture)
    report = scan_repository(
        root,
        _metadata(f"fixtures/{fixture}"),
        fetch=lambda _url: None,
        post=_osv_empty,
    )

    assert report["scan"]["status"] == "completed"
    assert expected_ecosystem in report["scan"]["coverage"]["ecosystems"]
    assert report["scan"]["provenance"]["commit"] == "0123456789abcdef0123456789abcdef01234567"
    assert report["scan"]["provenance"]["ref"] == "refs/heads/main"
    assert report["scan"]["provenance"]["trigger"] == "workflow_dispatch"
    assert report["dependencies"]
    assert to_sarif(report)["runs"]
    assert cyclonedx(report)["components"]
    assert spdx(report)["packages"]


def test_monorepository_fixture_reports_each_ecosystem_and_manifest(tmp_path):
    report = scan_repository(
        _copy_fixture(tmp_path, "monorepo"),
        _metadata("fixtures/monorepo", "push"),
        fetch=lambda _url: None,
        post=_osv_empty,
    )
    coverage = report["scan"]["coverage"]
    ecosystems = {item["ecosystem"]: item for item in coverage["ecosystem_coverage"]}

    assert report["scan"]["status"] == "completed"
    assert {"npm", "PyPI"} <= set(ecosystems)
    assert ecosystems["npm"]["dependencies"] >= 1
    assert ecosystems["PyPI"]["dependencies"] >= 1
    assert any(item["manifest"].startswith("apps/web/") for item in report["dependencies"])
    assert any(item["manifest"].startswith("services/api/") for item in report["dependencies"])


def test_unsupported_repository_fixture_is_never_ingested_as_clean(tmp_path):
    report = scan_repository(
        _copy_fixture(tmp_path, "unsupported-elixir"),
        _metadata("fixtures/unsupported-elixir"),
        fetch=lambda _url: None,
        post=_osv_empty,
    )

    assert report["scan"]["status"] == "unsupported"
    assert report["scan"]["coverage"]["unsupported_manifests"] >= 1
    with pytest.raises(InvalidReportError, match="unsupported"):
        application_from_report(report)


def test_offline_repository_fixture_is_explicitly_partial(tmp_path):
    report = scan_repository(
        _copy_fixture(tmp_path, "offline-python"),
        _metadata("fixtures/offline-python"),
        fetch=offline_fetcher,
        post=None,
    )

    assert report["scan"]["status"] == "partial"
    assert report["scan"]["coverage"]["advisory_status"] == "disabled"
    assert report["scan"]["limitations"]
    application, _findings = application_from_report(report)
    assert application.status == "partial"


def test_osv_batch_post_retries_transient_503_responses():
    class Handler(BaseHTTPRequestHandler):
        attempts = 0

        def do_POST(self):
            type(self).attempts += 1
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            status = 503 if type(self).attempts < 3 else 200
            body = b'{"results": []}'
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = http_poster(
            f"http://127.0.0.1:{server.server_port}/querybatch",
            {"queries": []},
        )
        assert result == {"results": []}
        assert Handler.attempts == 3
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
