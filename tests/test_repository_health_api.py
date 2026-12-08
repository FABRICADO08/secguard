from backend.config import settings
from backend.model.application import Application
from backend.storage.scans import save_application


def _health(score, status="measured"):
    aspect = {
        "score": score,
        "grade": "A" if score >= 90 else "B",
        "stars": 5.0,
        "status": status,
        "explanation": {"formula": "fixture", "drivers": [], "limitations": []},
    }
    return {
        "scoring_version": "repository-health/2",
        "overall": aspect,
        "security": aspect,
        "open_source": aspect,
        "maintainability": aspect,
    }


def _scan(commit, score, moment):
    application = Application.create(
        requested_url="github://acme/api",
        final_url="github://acme/api",
        name="API",
    )
    application.platform = "Repository"
    application.updated_at = moment
    application.repository = {
        "repository": {"name": "acme/api", "commit": commit},
        "scan": {"status": "completed"},
        "health": _health(score),
    }
    save_application(application.to_dict())
    return application.id


def test_repository_portfolio_exposes_aggregated_dimension_health(client, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    monkeypatch.setattr(settings, "GITHUB_CLIENT_SECRET", "")
    _scan("first", 70, "2026-12-07T10:00:00+00:00")
    _scan("second", 90, "2026-12-08T10:00:00+00:00")

    response = client.get("/api/repositories")

    assert response.status_code == 200
    health = response.get_json()["health"]
    assert health["systems_total"] == 1
    assert health["systems_measured"] == 1
    assert health["overall"]["score"] == 90
    assert health["security"]["score"] == 90


def test_repository_health_history_returns_ordered_scan_snapshots(client, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    _scan("first", 70, "2026-12-07T10:00:00+00:00")
    latest = _scan("second", 90, "2026-12-08T10:00:00+00:00")

    response = client.get(f"/api/applications/{latest}/health-history")

    assert response.status_code == 200
    history = response.get_json()["history"]
    assert len(history) == 2
    assert [entry["commit"] for entry in history] == ["first", "second"]
    assert [entry["health"]["overall"]["score"] for entry in history] == [70, 90]


def test_health_history_rejects_non_repository_applications(client):
    application = Application.create("https://example.test", "https://example.test")
    save_application(application.to_dict())

    response = client.get(f"/api/applications/{application.id}/health-history")

    assert response.status_code == 409
