from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_privacy_register_backup_is_scheduled_and_authenticated():
    workflow = (ROOT / ".github" / "workflows" / "privacy-register-backup.yml").read_text(encoding="utf-8")
    assert 'cron: "37 1 * * *"' in workflow
    assert "SECGUARD_PRIVACY_EXPORT_API_TOKEN" in workflow
    assert "SECGUARD_PRODUCTION_URL" in workflow
    assert "vars.SECGUARD_PRODUCTION_URL || 'https://secguard-ascaatfxd4brgqer.brazilsouth-01.azurewebsites.net'" in workflow
    assert "/api/privacy/deletions/export" in workflow
    assert 'Authorization: Bearer $SECGUARD_PRIVACY_EXPORT_API_TOKEN' in workflow
    assert "https://*)" in workflow


def test_privacy_register_backup_encrypts_verifies_and_uploads_only_ciphertext():
    workflow = (ROOT / ".github" / "workflows" / "privacy-register-backup.yml").read_text(encoding="utf-8")
    assert "--symmetric --cipher-algo AES256" in workflow
    assert "cmp \"$REGISTER\" \"$BACKUP_DIR/verified.json\"" in workflow
    assert '"postgres/privacy/$ENCRYPTED_FILE"' in workflow
    assert '"postgres/privacy/secguard-privacy-$STAMP.manifest.json"' in workflow
    assert "rm -rf \"$RUNNER_TEMP/secguard-privacy-backup\"" in workflow
    assert "upload-artifact" not in workflow

def test_real_restore_workflow_can_verify_and_replay_external_privacy_tombstones():
    workflow = (ROOT / ".github" / "workflows" / "restore-encrypted-neon-backup.yml").read_text(encoding="utf-8")
    assert "privacy_register_blob" in workflow
    assert "privacy_manifest_blob" in workflow
    assert "gpg" in workflow
    assert "decrypted_register_sha256" in workflow
    assert "scripts/replay_privacy_deletions.py" in workflow
    assert "failed\": 0" in workflow or 'result.get("failed") != 0' in workflow
    assert "privacy-replay-evidence.json" in workflow

 
def test_azure_easy_auth_excludes_privacy_export_but_keeps_flask_token_guard():
    workflow = (ROOT / ".github" / "workflows" / "main_secguard.yml").read_text(encoding="utf-8")
    assert '"/api/privacy/deletions/export"' in workflow
    assert "privacy export remains protected by Flask require_api_token and SECGUARD_API_TOKEN" in workflow
