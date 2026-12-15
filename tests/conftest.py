import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

pytest_plugins = ("tests.test_github_auth",)

from backend.config import settings
from backend.security import rate_limit


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Create an API test client backed by isolated file storage."""
    from backend import app as app_module
    from backend.storage import scans, sessions

    monkeypatch.setattr(scans, "APPLICATIONS_DIR", tmp_path / "applications")
    monkeypatch.setattr(sessions, "SESSIONS_DIR", tmp_path / "sessions")
    app_module.app.config.update(TESTING=True)
    return app_module.app.test_client()


def post_model_upload(client, endpoint, document, filename):
    """Post a model document as the named multipart upload."""
    import io
    import json

    return client.post(
        endpoint,
        data={
            "model": (
                io.BytesIO(json.dumps(document).encode("utf-8")),
                filename,
            )
        },
        content_type="multipart/form-data",
    )


@pytest.fixture(autouse=True)
def isolated_audit_log(tmp_path, monkeypatch):
    """Write audit entries to a per-test file instead of the repository's data folder."""
    from backend.storage import audit

    monkeypatch.setattr(audit, "AUDIT_FILE", tmp_path / "audit" / "audit.jsonl")


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    """Keep the process-wide limiter from leaking between tests."""

    rate_limit.limiter.reset()

    yield

    rate_limit.limiter.reset()


@pytest.fixture
def allow_local_targets(monkeypatch):
    """Authorize the loopback fixture hosts the discovery tests scan."""

    monkeypatch.setattr(
        settings,
        "ALLOWED_TARGET_HOSTS",
        frozenset({"127.0.0.1", "localhost"}),
    )


def _assert_recommendation_guidance(item):
    if item["guidance_status"] == "actionable":
        assert item["action"]
        assert item["recommendation"] == item["action"]
        return
    assert item["action"] is None
    assert item["guidance_unavailable_reason"]


def _assert_recommendation_priority(item):
    assert item["priority"] in {"P0", "P1", "P2", "P3"}
    assert 0 <= item["priority_score"] <= 100


def _assert_verification_step(step):
    assert step["step"]
    assert step["expected_result"]


def _assert_recommendation_verification(item):
    steps = item.get("verification_steps") or [item["verification_step"]]
    assert steps
    for step in steps:
        _assert_verification_step(step)
    assert all(link["url"].startswith("https://") for link in item["guidance_links"])


def assert_recommendation_contract(security):
    recommendations = security["recommendations"]
    findings = security["findings"]
    assert isinstance(recommendations, list)
    assert sum(item["finding_count"] for item in recommendations) == len(findings)
    scores = [item["priority_score"] for item in recommendations]
    assert scores == sorted(scores, reverse=True)
    for item in recommendations:
        assert item["guidance_status"] in {"actionable", "unavailable"}
        _assert_recommendation_priority(item)
        _assert_recommendation_guidance(item)
        _assert_recommendation_verification(item)
