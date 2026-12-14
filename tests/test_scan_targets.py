from backend.portfolio.scan_targets import (
    create_target,
    hydrate_targets,
    record_target_result,
    target_summary,
    update_target,
)


def test_url_target_rejects_unsupported_schemes_and_embedded_credentials():
    import pytest

    with pytest.raises(ValueError):
        create_target("url", "file:///etc/passwd")
    with pytest.raises(ValueError):
        create_target("url", "https://user:password@example.com")


def test_repository_target_is_canonical_and_daily_by_default():
    target = create_target("repository", "https://github.com/Acme/Portal.git")

    assert target["source"] == "Acme/Portal"
    assert target["type"] == "repository"
    assert target["schedule"] == "daily"
    assert target["status"] == "pending"


def test_model_targets_are_manual_by_default_and_cannot_be_scheduled_daily():
    import pytest

    target = create_target("mendix", "CustomerApp.mpr")

    assert target["schedule"] == "manual"
    with pytest.raises(ValueError, match="only for URL and GitHub repository"):
        update_target(target, {"schedule": "daily"})


def test_hydration_infers_legacy_repository_and_url_without_changing_identity():
    application = {
        "id": "existing-application-id",
        "name": "Legacy repository",
        "platform": "Repository",
        "status": "analyzed",
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-02T00:00:00+00:00",
        "repository": {"repository": {"name": "Acme/Portal"}},
    }

    targets = hydrate_targets(application)

    assert application["id"] == "existing-application-id"
    assert len(targets) == 1
    assert targets[0]["type"] == "repository"
    assert targets[0]["source"] == "Acme/Portal"
    assert targets[0]["status"] == "completed"
    assert targets[0]["last_scan"]["application_id"] == "existing-application-id"


def test_target_scan_history_is_independent_and_bounded():
    target = create_target("url", "https://example.com")
    first = record_target_result(target, "completed", application_id="scan-1")
    second = record_target_result(target, "partial", application_id="scan-2")

    assert target["status"] == "partial"
    assert target["last_scan"] == second
    assert [item["application_id"] for item in target["history"]] == ["scan-1", "scan-2"]
    assert first["status"] == "completed"


def test_application_target_summary_distinguishes_empty_paused_partial_and_running():
    url = create_target("url", "https://example.com")
    paused = create_target("mendix", "model.json")
    update_target(paused, {"enabled": False})

    assert target_summary([])["status"] == "pending"
    assert target_summary([paused])["status"] == "paused"
    assert target_summary([url, paused])["status"] == "pending"

    record_target_result(url, "completed")
    assert target_summary([url, paused])["status"] == "completed"

    record_target_result(url, "running")
    assert target_summary([url, paused])["status"] == "running"

    record_target_result(url, "failed")
    assert target_summary([url, paused])["status"] == "failed"
