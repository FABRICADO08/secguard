import json
import shutil
from pathlib import Path

import pytest

from backend.repository.ingest import InvalidReportError, application_from_report
from backend.repository.mendix import find_projects
from backend.repository.sarif import to_sarif
from backend.repository.scanner import scan_repository as _scan_repository


def scan_repository(*args, **kwargs):
    # These synthetic fixtures have no Git history; explicitly request history
    # analysis so the test asserts the intended scanner result, not an opt-out.
    kwargs.setdefault("secret_history", True)
    return _scan_repository(*args, **kwargs)

FIXTURE = Path(__file__).parent / "fixtures" / "mendix_model_access.json"


def _mendix_repository(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "App.mpr").write_bytes(b"")
    (tmp_path / "node_modules" / "widget").mkdir(parents=True)
    (tmp_path / "node_modules" / "widget" / "Bundled.mpr").write_bytes(b"")
    return tmp_path


def test_find_projects_skips_vendored_directories(tmp_path):
    assert find_projects(_mendix_repository(tmp_path)) == ["App.mpr"]


def test_repository_without_mendix_has_no_mendix_section(tmp_path):
    assert "mendix" not in scan_repository(tmp_path)


def _assert_partial_scan(report):
    assert report["scan"]["status"] == "partial"
    assert report["scan"]["coverage"]["mendix_projects_incomplete"] == 1
    assert report["scan"]["limitations"][0]["path"] == "App.mpr"


def test_project_without_export_is_reported_as_not_analysed(tmp_path):
    report = scan_repository(_mendix_repository(tmp_path))

    assert [item["path"] for item in report["mendix"]["projects"]] == ["App.mpr"]
    assert report["mendix"]["analyzed"] is False
    assert report["mendix"]["status"] == "analysis_partial"
    assert report["mendix"]["projects"][0]["status"] == "analysis_partial"
    assert report["mendix"]["projects"][0]["reason"]
    assert not [item for item in report["findings"] if item["rule_id"].startswith("MXSEC-")]
    _assert_partial_scan(report)


def _assert_project_findings(report):
    findings = [item for item in report["findings"] if item["rule_id"].startswith("MXSEC-")]
    assert report["mendix"]["findings"] == len(findings) > 0
    assert {item["location"] for item in findings} == {"App.mpr"}
    assert all(item["evidence"]["element"] in item["title"] for item in findings)


def test_export_findings_are_located_at_the_project(tmp_path):
    root = _mendix_repository(tmp_path)
    model = tmp_path / "export.json"
    shutil.copy(FIXTURE, model)
    report = scan_repository(root, {"name": "acme/portal"}, mendix_model=model)

    assert report["mendix"]["analyzed"] is True
    assert report["mendix"]["status"] == "analysis_completed"
    assert report["mendix"]["projects"][0]["status"] == "analysis_completed"
    assert report["scan"]["status"] == "completed"
    assert report["scan"]["coverage"]["mendix_projects_analyzed"] == 1
    assert report["health"]["security"]["score"] < 100
    _assert_project_findings(report)


def test_partial_mendix_report_is_not_ingested_as_clean(tmp_path):
    root = _two_projects(tmp_path / "repo")
    exports = tmp_path / "exports"
    (exports / "orders").mkdir(parents=True)
    shutil.copy(FIXTURE, exports / "orders" / "Orders.mpr.json")

    report = scan_repository(root, {"name": "acme/portal"}, mendix_model=exports)
    application, _ = application_from_report(json.loads(json.dumps(report)))

    assert report["scan"]["status"] == "partial"
    assert application.status == "partial"
    assert application.repository["scan"]["limitations"]


def test_unreadable_export_is_reported_without_failing(tmp_path):
    root = _mendix_repository(tmp_path)
    model = tmp_path / "export.json"
    model.write_text("not json", encoding="utf-8")

    report = scan_repository(root, mendix_model=model)

    assert report["mendix"]["analyzed"] is False
    assert report["mendix"]["projects"][0]["status"] == "invalid_export"
    assert "Could not analyse" in report["mendix"]["projects"][0]["reason"]


def test_mendix_findings_survive_ingest_and_sarif(tmp_path):
    root = _mendix_repository(tmp_path)
    report = scan_repository(root, {"name": "acme/portal"}, mendix_model=FIXTURE)
    report = json.loads(json.dumps(report))

    _, findings = application_from_report(report)
    mendix = [item for item in findings if item["rule_id"].startswith("MXSEC-")]
    assert mendix and {item["platform"] for item in mendix} == {"Mendix"}

    rules = {rule["id"]: rule for rule in to_sarif(report)["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["MXSEC-101"]["shortDescription"]["text"] != "MXSEC-101"


def _two_projects(tmp_path):
    for name in ("billing/Billing.mpr", "orders/Orders.mpr", "releases/Backup.mpr"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(b"")
    return tmp_path


def test_each_project_is_analysed_from_its_own_export(tmp_path):
    root = _two_projects(tmp_path / "repo")
    exports = tmp_path / "exports"
    (exports / "orders").mkdir(parents=True)
    shutil.copy(FIXTURE, exports / "orders" / "Orders.mpr.json")

    report = scan_repository(root, mendix_model=exports)

    status = {item["path"]: item["analyzed"] for item in report["mendix"]["projects"]}
    assert status == {"billing/Billing.mpr": False, "orders/Orders.mpr": True}
    assert report["mendix"]["analyzed"] is False
    assert {item["location"] for item in report["findings"] if item["rule_id"].startswith("MXSEC-")} == {
        "orders/Orders.mpr"
    }


def test_single_export_is_not_guessed_onto_several_projects(tmp_path):
    report = scan_repository(_two_projects(tmp_path), mendix_model=FIXTURE)

    assert not any(item["analyzed"] for item in report["mendix"]["projects"])
    assert not [item for item in report["findings"] if item["rule_id"].startswith("MXSEC-")]


def _ingestable(tmp_path):
    report = scan_repository(_mendix_repository(tmp_path), {"name": "acme/portal"}, mendix_model=FIXTURE)
    return json.loads(json.dumps(report))


def test_ingest_keeps_the_mendix_status(tmp_path):
    report = _ingestable(tmp_path)

    application, _ = application_from_report(report)

    assert application.repository["mendix"]["projects"][0]["path"] == "App.mpr"
    assert application.repository["mendix"]["analyzed"] is True
    assert application.repository["scan"]["status"] == "completed"
    assert application.status == "analyzed"


@pytest.mark.parametrize(
    "forge",
    [
        lambda report: report.pop("mendix"),
        lambda report: report["mendix"]["projects"][0].update(analyzed=False),
        lambda report: report["findings"][0].update(location="Other.mpr"),
        lambda report: report["findings"][0].update(rule_id="MXSEC-999"),
    ],
)
def test_ingest_rejects_mendix_findings_without_an_analysed_project(tmp_path, forge):
    report = _ingestable(tmp_path)
    assert report["findings"][0]["rule_id"].startswith("MXSEC-")
    forge(report)

    with pytest.raises(InvalidReportError):
        application_from_report(report)


def test_export_diagnostics_are_attached_to_each_project(tmp_path):
    root = _mendix_repository(tmp_path / "repo")
    diagnostics = tmp_path / "diagnostics.jsonl"
    diagnostics.write_text(
        json.dumps({
            "path": "App.mpr",
            "status": "unsupported_version",
            "version": "9.24.0",
            "reason": "SecGuard supports Mendix Studio Pro 10.0.0 and later; this project version is older than 10.0.0.",
        }) + "\n",
        encoding="utf-8",
    )
    report = scan_repository(root, mendix_diagnostics=diagnostics)
    project = report["mendix"]["projects"][0]
    assert project["status"] == "unsupported_version"
    assert project["mxbuild"]["version"] == "9.24.0"
    assert "10.0.0" in project["reason"]
    assert report["scan"]["status"] == "partial"


def test_invalid_export_overrides_successful_export_diagnostic(tmp_path):
    root = _mendix_repository(tmp_path / "repo")
    export = tmp_path / "export.json"
    export.write_text("not json", encoding="utf-8")
    diagnostics = tmp_path / "diagnostics.jsonl"
    diagnostics.write_text(
        json.dumps({"path": "App.mpr", "status": "analysis_completed"}) + "\n",
        encoding="utf-8",
    )
    report = scan_repository(root, mendix_model=export, mendix_diagnostics=diagnostics)
    assert report["mendix"]["projects"][0]["status"] == "invalid_export"
    assert report["mendix"]["projects"][0]["mxbuild"]["status"] == "analysis_completed"


def test_diagnostics_ignore_unknown_status_and_bound_fields(tmp_path):
    root = _mendix_repository(tmp_path / "repo")
    diagnostics = tmp_path / "diagnostics.jsonl"
    diagnostics.write_text(
        json.dumps({"path": "App.mpr", "status": "clean", "reason": "x" * 1000}) + "\n",
        encoding="utf-8",
    )
    report = scan_repository(root, mendix_diagnostics=diagnostics)
    assert report["mendix"]["projects"][0]["status"] == "analysis_partial"
    assert "mxbuild" not in report["mendix"]["projects"][0]



def test_repository_report_exposes_complete_mendix_element_type_inventory(tmp_path):
    root = _mendix_repository(tmp_path)
    report = scan_repository(root, {"name": "acme/portal"}, mendix_model=FIXTURE)

    inventory = report["mendix"]["projects"][0]["element_type_inventory"]
    assert inventory
    assert "DomainModels$Entity" in inventory
    assert "DomainModels$AccessRule" in inventory



def _assert_mendix_area_statuses(areas):
    assert areas["pages_and_client_actions"]["status"] == "partial"
    assert areas["java_actions"]["status"] == "inventory_only"
    assert areas["published_services"]["status"] == "inventory_only"


def _assert_mendix_partial_coverage(project):
    assert project["analyzed"] is True
    assert project["coverage_status"] == "partial"


def _assert_repository_mendix_coverage(report):
    assert report["scan"]["status"] == "partial"
    assert any(item["platform"] == "Mendix model coverage" for item in report["scan"]["limitations"])
    coverage = report["scan"]["coverage"]
    assert coverage["mendix_projects_analyzed"] == 1
    assert coverage["mendix_projects_incomplete"] == 1


def test_mendix_model_area_gaps_are_reported_as_partial_repository_coverage(tmp_path):
    root = _mendix_repository(tmp_path)
    export = tmp_path / "export.json"
    export.write_text(json.dumps({
        "units": [
            {"$Type": "Projects$Module", "name": "Sales", "$QualifiedName": "Sales"},
            {"$Type": "Pages$Page", "name": "Home", "$QualifiedName": "Sales.Home"},
            {"$Type": "Pages$DataGrid", "name": "OrdersGrid"},
            {"$Type": "JavaActions$JavaAction", "name": "ImportOrders", "$QualifiedName": "Sales.ImportOrders"},
            {"$Type": "ODataPublish$PublishedODataService2", "name": "PublicApi"},
        ]
    }), encoding="utf-8")

    report = scan_repository(root, {"name": "acme/portal"}, mendix_model=export)
    project = report["mendix"]["projects"][0]
    _assert_mendix_partial_coverage(project)
    _assert_mendix_area_statuses(project["model_area_coverage"])
    _assert_repository_mendix_coverage(report)

    application, _ = application_from_report(json.loads(json.dumps(report)))
    stored_mendix = application.repository["mendix"]
    stored_project = stored_mendix["projects"][0]
    assert stored_mendix["coverage_status"] == "partial"
    assert stored_project["coverage_status"] == "partial"
    assert stored_project["coverage_limitations"]
    assert stored_project["model_area_coverage"]["java_actions"]["status"] == "inventory_only"
    assert stored_project["model_area_coverage"]["published_services"]["status"] == "inventory_only"
    assert application.status == "partial"
    assert application.repository["scan"]["coverage"]["mendix_projects_exported"] == 1
    assert application.repository["scan"]["coverage"]["mendix_projects_partial_model_coverage"] == 1
    assert application.repository["scan"]["coverage"]["mendix_projects_fully_covered"] == 0


def test_export_only_repository_accepts_single_dump_mpr_json(tmp_path):
    export = tmp_path / "dump-mpr.json"
    shutil.copy(FIXTURE, export)
    report = scan_repository(tmp_path, mendix_model=export)

    assert report["mendix"]["analyzed"] is True
    assert report["mendix"]["projects"][0]["path"] == "dump-mpr.json"
    assert report["scan"]["status"] == "completed"
    assert [item for item in report["findings"] if item["rule_id"].startswith("MXSEC-")]


def test_export_only_repository_accepts_paired_mpr_json_files(tmp_path):
    exports = tmp_path / "exports"
    (exports / "Customer").mkdir(parents=True)
    shutil.copy(FIXTURE, exports / "Customer" / "Customer.mpr.json")
    report = scan_repository(tmp_path, mendix_model=exports)

    assert report["mendix"]["analyzed"] is True
    assert [item["path"] for item in report["mendix"]["projects"]] == [
        "Customer/Customer.mpr"
    ]
    assert report["scan"]["status"] == "completed"
    assert [item for item in report["findings"] if item["rule_id"].startswith("MXSEC-")]


def test_unpaired_export_only_json_is_reported_as_partial_when_invalid(tmp_path):
    exports = tmp_path / "exports"
    exports.mkdir()
    (exports / "dump-mpr.json").write_text("not json", encoding="utf-8")
    report = scan_repository(tmp_path, mendix_model=exports)

    assert report["mendix"]["analyzed"] is False
    assert report["mendix"]["projects"][0]["status"] == "invalid_export"
    assert report["scan"]["status"] == "partial"


def test_repository_mendix_scan_exposes_separate_low_code_health(tmp_path):
    root = _mendix_repository(tmp_path / "repo")
    export = tmp_path / "model.json"
    shutil.copy(FIXTURE, export)
    report = scan_repository(root, {"name": "acme/portal"}, mendix_model=export)

    health = report["mendix"]["projects"][0]["health"]
    assert health["platform"] == "Mendix"
    assert health["score"] is not None
    assert health["dimensions"]["model_security"]["evidence_count"] > 0
    assert "low-code-health/1" == health["score_version"]


def test_repository_mendix_health_is_not_measured_when_mxbuild_failed(tmp_path):
    root = _mendix_repository(tmp_path / "repo")
    diagnostics = tmp_path / "diagnostics.jsonl"
    diagnostics.write_text(
        json.dumps({
            "path": "App.mpr",
            "status": "build_failed",
            "version": "10.24.1",
            "reason": "MxBuild returned exit code 1.",
            "exit_code": 1,
        }) + "\\n",
        encoding="utf-8",
    )
    report = scan_repository(root, mendix_diagnostics=diagnostics)

    assert report["scan"]["status"] == "partial"
    assert report["mendix"]["projects"][0]["health"] == {}

def test_malformed_low_code_health_metadata_is_safely_normalized(tmp_path):
    report = _ingestable(tmp_path)
    report["mendix"]["projects"][0]["health"] = {
        "platform": "Mendix",
        "status": "partial",
        "dimensions": ["not-a-dimension-map"],
        "limitations": "not-a-list",
        "source_evidence": {
            "rule_ids": "not-a-list",
            "model_coverage_keys": None,
            "export_diagnostics": {"warnings": "not-a-list"},
        },
    }

    application, _ = application_from_report(report)
    health = application.health["low_code"]

    assert health["dimensions"] == {}
    assert health["limitations"] == []
    assert health["source_evidence"]["rule_ids"] == []
    assert health["source_evidence"]["model_coverage_keys"] == []
    assert health["source_evidence"]["export_diagnostics"]["warnings"] == []


def test_ingestion_persists_mendix_low_code_health_separately(tmp_path):
    root = _mendix_repository(tmp_path / "repo")
    report = scan_repository(root, {"name": "acme/portal"}, mendix_model=FIXTURE)
    application, _ = application_from_report(json.loads(json.dumps(report)))

    low_code = application.health["low_code"]
    assert low_code["platform"] == "Mendix"
    assert low_code["score"] is not None
    assert low_code["status"] == "partial"
    assert low_code["comparison"]["allowed"] is False
    assert low_code["dimensions"]["model_security"]["evidence_count"] > 0


def test_partial_multi_project_repository_health_is_not_averaged(tmp_path):
    root = _two_projects(tmp_path / "repo")
    exports = tmp_path / "exports"
    (exports / "orders").mkdir(parents=True)
    shutil.copy(FIXTURE, exports / "orders" / "Orders.mpr.json")
    report = scan_repository(root, {"name": "acme/portal"}, mendix_model=exports)
    application, _ = application_from_report(json.loads(json.dumps(report)))

    low_code = application.health["low_code"]
    assert low_code["score"] is not None
    assert low_code["status"] == "partial"
    assert low_code["comparison"]["allowed"] is False
    assert "billing/Billing.mpr" in low_code["limitations"][0]
    assert [item["path"] for item in low_code["projects"]] == [
        "billing/Billing.mpr",
        "orders/Orders.mpr",
    ]
    assert low_code["projects"][0]["health"]["status"] == "unavailable"
    assert low_code["projects"][0]["health"]["score"] is None
