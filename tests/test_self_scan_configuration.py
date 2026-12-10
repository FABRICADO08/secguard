"""Repository self-scan security configuration stays explicit and bounded."""

from pathlib import Path

from backend.secrets.config import load_secret_config


def test_secguard_self_scan_enables_bounded_git_history():
    config = load_secret_config(Path(__file__).resolve().parents[1])

    assert config.history_enabled is True
    assert config.history_max_commits == 1000
    assert config.history_timeout_seconds == 120
    assert config.errors == ()
