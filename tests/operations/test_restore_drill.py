"""Real Postgres restore drill including replay of an external deletion tombstone."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest

from backend.portfolio import triage as portfolio_triage
from backend.config import settings
from backend.storage import (
    application_names,
    audit,
    db,
    findings,
    objectives,
    retention,
    scans,
    teams,
    triage as triage_store,
)


def _application(application_id: str, updated_at: str, repository: str) -> dict:
    return {
        "id": application_id,
        "name": application_id,
        "final_url": "",
        "requested_url": "",
        "platform": "Repository",
        "created_at": updated_at,
        "updated_at": updated_at,
        "repository": {"repository": {"name": repository}},
    }


def _database_url(url: str, database: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, f"/{database}", parts.query, parts.fragment))


def _create_restore_database(source_url: str, target_name: str) -> str:
    import pg8000

    admin = pg8000.connect(**db._connection_kwargs(_database_url(source_url, "postgres")))
    admin.autocommit = True
    try:
        with admin.cursor() as cursor:
            cursor.execute(f'CREATE DATABASE "{target_name}"')
    finally:
        admin.close()
    return _database_url(source_url, target_name)


def _drop_restore_database(source_url: str, target_name: str) -> None:
    import pg8000

    admin = pg8000.connect(**db._connection_kwargs(_database_url(source_url, "postgres")))
    admin.autocommit = True
    try:
        with admin.cursor() as cursor:
            cursor.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s",
                (target_name,),
            )
            cursor.execute(f'DROP DATABASE IF EXISTS "{target_name}"')
    finally:
        admin.close()


def _configure_database(monkeypatch, url: str, data_dir: Path | None = None) -> None:
    import pg8000

    db.reset()
    db._ready.clear()
    monkeypatch.setattr(db, "use_database", lambda: True)
    monkeypatch.setattr(db, "_connector", lambda: pg8000.connect(**db._connection_kwargs(url)))
    if data_dir is not None:
        monkeypatch.setattr(scans, "APPLICATIONS_DIR", data_dir / "applications")


def _seed_source_database() -> None:
    apps = [
        _application("old-delete", "2025-01-01T00:00:00+00:00", "example/obsolete"),
        _application("latest-scan", "2026-12-02T00:00:00+00:00", "example/secguard"),
        _application("stale-retention", "2025-01-01T00:00:00+00:00", "example/web"),
        _application("latest-web", "2026-12-02T00:00:00+00:00", "example/web"),
    ]
    for app in apps:
        scans.save_application(app)
    findings.save_findings("old-delete", [{"id": "finding-delete-1", "severity": "medium"}])
    findings.save_findings("latest-scan", [{"id": "finding-restore-1", "severity": "high"}])
    teams.save([{"id": "platform", "name": "Platform", "applications": [app["id"] for app in apps]}])
    objectives.save({"min_health": 90})
    application_names.set_name("example/obsolete", "Obsolete")
    system = portfolio_triage.system_key(apps[0])
    triage_store.update_record(
        system, "finding-delete-1",
        lambda _: ({"status": "open", "ticket": {"id": "GH-123"}}, ""),
    )
    audit.record({
        "at": 1796256000.0, "actor": "github:restore-drill",
        "method": "POST", "path": "/api/restore-drill",
        "status": 200, "address": "127.0.0.1",
    })


def _prepare_data_directory(root: Path) -> Path:
    data_dir = root / "data"
    for folder in ("applications/old-delete", "reports/old-delete", "reports", "evidence", "uploads/old-delete"):
        (data_dir / folder).mkdir(parents=True, exist_ok=True)
    (data_dir / "applications" / "old-delete" / "metadata.json").write_text('{"app":"old-delete"}', encoding="utf-8")
    (data_dir / "reports" / "old-delete" / "report.pdf").write_bytes(b"%PDF-1.7 deleted report")
    (data_dir / "uploads" / "old-delete" / "upload.bin").write_bytes(b"deleted upload")
    (data_dir / "reports" / "portfolio.pdf").write_bytes(b"%PDF-1.7 representative report")
    (data_dir / "evidence" / "upload.json").write_text('{"artifact":"representative"}', encoding="utf-8")
    return data_dir


def _write_external_deletion_ledger(root: Path) -> Path:
    ledger = root / "external-deletion-ledger.jsonl"
    events = [
        {
            "event": "deletion.requested", "request_id": "delete-before-restore",
            "application_id": "old-delete", "system": "github:example/obsolete",
            "repository": "example/obsolete", "reason": "privacy request",
            "actor": "privacy-operator", "at": 1796256100.0,
        },
        {
            "event": "deletion.completed", "request_id": "delete-before-restore",
            "application_id": "old-delete", "status": "completed", "at": 1796256200.0,
        },
    ]
    ledger.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    return ledger


def _run_restore_script(source_url: str, target_url: str, data_dir: Path, output_dir: Path, ledger: Path) -> None:
    env = os.environ.copy()
    env.update({
        "SECGUARD_DRILL_SOURCE_POSTGRES_URL": source_url,
        "SECGUARD_DRILL_TARGET_POSTGRES_URL": target_url,
        "SECGUARD_DRILL_DATA_DIR": str(data_dir),
        "SECGUARD_DRILL_OUTPUT_DIR": str(output_dir),
        "SECGUARD_DRILL_DELETION_LEDGER_FILE": str(ledger),
    })
    result = subprocess.run(
        ["bash", "scripts/restore_drill.sh"],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def _assert_restore_evidence(output_dir: Path) -> None:
    evidence = json.loads((output_dir / "result.json").read_text(encoding="utf-8"))
    replay = json.loads((output_dir / "deletion-replay.json").read_text(encoding="utf-8"))
    assert evidence["status"] == "passed"
    assert evidence["schema_version"] == db.SCHEMA_VERSION
    assert evidence["applications"] == 3
    assert evidence["findings"] == 1
    assert evidence["audit_entries"] == 2
    assert evidence["restored_data_files"] == 2
    assert evidence["deletion_replays"] == 1
    assert replay[0]["application_id"] == "old-delete"
    assert replay[0]["external_followup"][0]["count"] == 1
    assert evidence["elapsed_seconds"] >= 0
    for name in ("backup.sha256", "data.sha256", "restore-list.txt"):
        assert (output_dir / name).is_file()


def _assert_restored_application(monkeypatch, target_url: str, output_dir: Path) -> None:
    restored = output_dir / "restored-data"
    _configure_database(monkeypatch, target_url, restored)
    assert scans.load_application("latest-scan")["name"] == "latest-scan"
    assert scans.load_application("latest-web")["name"] == "latest-web"
    assert findings.load_findings("latest-scan")[0]["id"] == "finding-restore-1"
    assert findings.load_findings("old-delete") == []
    assert teams.load()[0]["applications"] == ["latest-scan", "stale-retention", "latest-web"]
    assert objectives.load()["min_health"] == 90
    assert application_names.name_for("example/obsolete") == ""
    assert triage_store.load_system("github:example/obsolete") == {}
    assert audit.recent(5)[0]["action"] == "privacy.deletion.replay"
    assert not (restored / "applications" / "old-delete").exists()
    assert not (restored / "reports" / "old-delete").exists()
    assert not (restored / "uploads" / "old-delete").exists()
    assert (restored / "reports" / "portfolio.pdf").read_bytes() == b"%PDF-1.7 representative report"
    uploaded = restored / "evidence" / "upload.json"
    assert json.loads(uploaded.read_text(encoding="utf-8")) == {"artifact": "representative"}


def _assert_audit_and_retention_survive_restore(monkeypatch, tmp_path: Path, target_url: str, output_dir: Path) -> None:
    _configure_database(monkeypatch, target_url, output_dir / "restored-data")
    with pytest.raises(Exception):
        with db._connection(init=audit._init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("UPDATE audit_log SET actor = 'tampered'")
    with pytest.raises(Exception):
        with db._connection(init=audit._init_schema) as connection, connection.cursor() as cursor:
            cursor.execute("TRUNCATE TABLE audit_log")
    monkeypatch.setattr(settings, "DELETION_LEDGER_PATH", str(tmp_path / "retention-ledger.jsonl"))
    result = retention.prune(days=30, now=datetime(2026, 12, 3, tzinfo=UTC))
    assert result["deleted"] == ["stale-retention"]
    assert not scans.application_exists("stale-retention")
    assert scans.application_exists("latest-web")


def test_restore_replays_external_deletion_tombstones_before_service_validation(monkeypatch, tmp_path):
    source_url = os.environ.get("SECGUARD_TEST_POSTGRES_URL")
    if not source_url:
        pytest.skip("SECGUARD_TEST_POSTGRES_URL is not configured")
    required = ("pg_dump", "pg_restore", "psql", "tar", "sha256sum")
    missing = [tool for tool in required if not shutil.which(tool)]
    if missing:
        pytest.skip(f"Restore tools missing: {', '.join(missing)}")

    target_name = f"secguard_restore_{uuid.uuid4().hex[:12]}"
    target_url = _create_restore_database(source_url, target_name)
    output_dir = Path(os.environ.get("SECGUARD_DRILL_OUTPUT_DIR", tmp_path / "restore-drill"))
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        _configure_database(monkeypatch, source_url)
        _seed_source_database()
        data_dir = _prepare_data_directory(tmp_path)
        ledger = _write_external_deletion_ledger(tmp_path)
        _run_restore_script(source_url, target_url, data_dir, output_dir, ledger)
        _assert_restore_evidence(output_dir)
        _assert_restored_application(monkeypatch, target_url, output_dir)
        _assert_audit_and_retention_survive_restore(monkeypatch, tmp_path, target_url, output_dir)
    finally:
        db.reset()
        _drop_restore_database(source_url, target_name)
