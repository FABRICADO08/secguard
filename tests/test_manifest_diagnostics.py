import json

from backend.repository.manifests import discover_dependencies_with_limitations
from backend.repository.scanner import scan_repository as _scan_repository


def scan_repository(*args, **kwargs):
    # These synthetic fixtures have no Git history; explicitly request history
    # analysis so the test asserts the intended scanner result, not an opt-out.
    kwargs.setdefault("secret_history", True)
    return _scan_repository(*args, **kwargs)


def test_invalid_pyproject_is_reported_as_partial_coverage(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[project\nname = \"broken\"\ndependencies = [\"requests==2.31.0\"]\n",
        encoding="utf-8",
    )

    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)

    assert dependencies == []
    assert len(limitations) == 1
    assert limitations[0]["path"] == "pyproject.toml"
    assert "syntax is invalid" in limitations[0]["reason"]

    report = scan_repository(tmp_path, {"name": "acme/broken"})

    assert report["scan"]["status"] == "partial"
    assert report["scan"]["limitations"] == limitations


def test_valid_json_manifest_remains_scannable(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"left-pad": "1.3.0"}}),
        encoding="utf-8",
    )

    dependencies, limitations = discover_dependencies_with_limitations(tmp_path)

    assert limitations == []
    assert any(item.name == "left-pad" for item in dependencies)
