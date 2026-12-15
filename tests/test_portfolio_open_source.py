from backend.portfolio.open_source import open_source_overview
from backend.repository.scanner import scan_repository as _scan_repository


def scan_repository(*args, **kwargs):
    # These synthetic fixtures have no Git history; explicitly request history
    # analysis so the test asserts the intended scanner result, not an opt-out.
    kwargs.setdefault("secret_history", True)
    return _scan_repository(*args, **kwargs)


def _dependency(name, version, **extra):
    return {
        "name": name,
        "ecosystem": "npm",
        "version": version,
        "direct": True,
        "scope": "runtime",
        "license_spdx": "MIT",
        "license_category": "permissive",
        "reachability": "imported",
        "freshness": {"latest": "4.17.21", "behind": {"major": 0, "minor": 0, "patch": 6}},
        "vulnerabilities": [],
        **extra,
    }


LODASH_ADVISORY = {
    "id": "GHSA-lodash",
    "severity": "CRITICAL",
    "summary": "Prototype pollution",
    "minimum_fix": "4.17.19",
    "source": "OSV",
    "url": "https://osv.dev/vulnerability/GHSA-lodash",
    "source_modified_at": "2026-12-01T00:00:00Z",
    "aliases": ["CVE-2020-8203"],
}


def _ingest(client, tmp_path, name, dependencies, **options):
    root = tmp_path / name.replace("/", "_")
    root.mkdir(exist_ok=True)
    (root / "app.py").write_text("def main():\n    return 1\n")
    report = scan_repository(root, {"name": name, "provider": "github"})
    report["dependencies"] = dependencies
    report["vulnerabilities"] = list(options.get("advisories", ()))
    advisory_status = options.get("advisory_status", "available")
    report["advisory_sources"] = {"osv": {
        "source": "OSV",
        "status": advisory_status,
        "checked_at": "2026-12-07T00:00:00+00:00",
        "latest_record_modified_at": "2026-12-01T00:00:00Z",
    }}
    report["statistics"]["advisory_lookup_status"] = advisory_status
    report["statistics"]["advisory_coverage_complete"] = advisory_status in {"available", "not_applicable"}
    scan_metadata = options.get("scan_metadata")
    if scan_metadata:
        report["scan"]["status"] = scan_metadata.get("status") or report["scan"]["status"]
        report["scan"]["coverage"]["unsupported_manifests"] = scan_metadata.get("unsupported_manifests", 0)
    response = client.post("/api/repository/scans", json=report)
    assert response.status_code == 201, response.get_json()
    return response.get_json()["application_id"]


def test_libraries_are_folded_across_systems(client, tmp_path):
    vulnerable = _dependency("lodash", "4.17.15", vulnerabilities=[LODASH_ADVISORY["id"]])
    api = _ingest(client, tmp_path, "acme/api", [vulnerable, _dependency("left-pad", "1.3.0")], advisories=[LODASH_ADVISORY])
    web = _ingest(client, tmp_path, "acme/web", [_dependency("Lodash", "4.17.21"), _dependency(
        "gpl-lib", "1.0.0", license_spdx="GPL-3.0-only", license_category="strong-copyleft",
        freshness={"latest": "3.0.0", "behind": {"major": 2}},
    )])

    payload = client.get("/api/portfolio/open-source").get_json()

    assert payload["success"] is True
    _assert_libraries(payload["libraries"], api, web)
    _assert_totals(payload["totals"])
    _assert_systems({system["id"]: system for system in payload["systems"]}, api, web)


def _assert_lodash(lodash, api, web):
    assert lodash["systems"] == 2
    assert lodash["versions"] == ["4.17.15", "4.17.21"]
    assert lodash["severity"] == "critical"
    assert lodash["advisories"][0]["summary"] == "Prototype pollution"
    assert lodash["advisories"][0]["source"] == "OSV"
    assert lodash["advisories"][0]["source_url"] == "https://osv.dev/vulnerability/GHSA-lodash"
    assert lodash["advisories"][0]["aliases"] == ["CVE-2020-8203"]
    usage = {item["system_id"]: item["advisories"] for item in lodash["usages"]}
    assert usage == {api: ["GHSA-lodash"], web: []}


def _assert_libraries(listed, api, web):
    libraries = {library["name"].lower(): library for library in listed}
    assert listed[0]["name"] == "lodash"
    _assert_lodash(libraries["lodash"], api, web)
    _assert_copyleft(libraries["gpl-lib"])

def _assert_copyleft(library):
    assert library["license_risk"] is True and library["major_behind"] == 2
    assert library["license"] == "GPL-3.0-only" and library["systems"] == 1


def _assert_totals(totals):
    assert totals == {
        "systems": 2, "libraries": 3, "usages": 4, "vulnerable": 1, "major_behind": 1, "license_risk": 1,
        "advisories": {"critical": 1, "high": 0, "medium": 0, "low": 0, "informational": 0},
        "advisory_incomplete": 0,
        "license_categories": {"permissive": 2, "strong-copyleft": 1},
        "license_policy_violations": 0,
        "license_policy_reviews": 1,
        "license_policy_exceptions": 0,
        "inventory_unavailable": 0,
    }


def _assert_systems(systems, api, web):
    assert systems[api]["vulnerable"] == 1 and systems[api]["severity"] == "critical"
    assert systems[api]["dependencies"] == 2 and systems[api]["direct"] == 2
    assert systems[web]["license_risk"] == 1 and systems[web]["major_behind"] == 1


def test_only_the_latest_scan_of_a_system_counts(client, tmp_path):
    _ingest(client, tmp_path, "acme/api", [_dependency("lodash", "4.17.15", vulnerabilities=[LODASH_ADVISORY])])
    _ingest(client, tmp_path, "acme/api", [_dependency("lodash", "4.17.21")])

    payload = client.get("/api/portfolio/open-source").get_json()

    assert payload["totals"]["systems"] == 1
    assert payload["libraries"][0]["versions"] == ["4.17.21"] and payload["totals"]["vulnerable"] == 0


def test_malformed_dependencies_are_ignored():
    applications = [{"id": "a", "name": "api", "platform": "Repository", "requested_url": "github://acme/api"},
                    {"id": "b", "name": "site", "platform": "Generic", "requested_url": "https://example.test"}]
    stored = {"a": {"repository": {"dependencies": ["x", {"name": ""}, {"name": "ok", "vulnerabilities": "bad",
                                                                       "freshness": {"behind": {"major": True}}}]}}}

    overview = open_source_overview(applications, lambda key: stored.get(key, {}))

    assert [library["name"] for library in overview["libraries"]] == ["ok"]
    assert overview["libraries"][0]["major_behind"] == 0 and overview["libraries"][0]["license_category"] == "unknown"
    assert overview["totals"]["systems"] == 1


def test_open_source_view_is_empty_without_repository_scans(client):
    payload = client.get("/api/portfolio/open-source").get_json()

    assert payload["systems"] == [] and payload["libraries"] == [] and payload["totals"]["libraries"] == 0


def test_pypi_spellings_fold_and_latest_release_follows_the_newest_scan(client, tmp_path):
    older = _dependency("zope.interface", "5.0.0", ecosystem="PyPI", freshness={"latest": "5.0.0", "behind": {}})
    newer = _dependency("zope_interface", "5.0.0", ecosystem="PyPI", freshness={"latest": "6.0.0", "behind": {"major": 1}})
    _ingest(client, tmp_path, "acme/zeta", [older])
    _ingest(client, tmp_path, "acme/alpha", [newer])

    libraries = client.get("/api/portfolio/open-source").get_json()["libraries"]

    assert len(libraries) == 1
    assert libraries[0]["systems"] == 2 and libraries[0]["latest"] == "6.0.0"
    assert libraries[0]["name"] == "zope_interface" and libraries[0]["aliases"] == ["zope.interface"]


def test_each_installed_version_keeps_its_own_fix(client, tmp_path):
    advisories = [
        {**LODASH_ADVISORY, "package": "demo", "version": "1.0.0", "minimum_fix": "1.2.0"},
        {**LODASH_ADVISORY, "package": "demo", "version": "2.0.0", "minimum_fix": "2.2.0"},
    ]
    dependencies = [
        _dependency("demo", "1.0.0", vulnerabilities=["GHSA-lodash"], manifest="a/package.json"),
        _dependency("demo", "2.0.0", vulnerabilities=["GHSA-lodash"], manifest="b/package.json"),
    ]
    _ingest(client, tmp_path, "acme/mono", dependencies, advisories=advisories)

    library = client.get("/api/portfolio/open-source").get_json()["libraries"][0]

    assert [advisory["minimum_fix"] for advisory in library["advisories"]] == ["1.2.0, 2.2.0"]


def test_open_source_portfolio_surfaces_incomplete_advisory_coverage(client, tmp_path):
    app_id = _ingest(
        client,
        tmp_path,
        "acme/partial",
        [_dependency("lodash", "4.17.21")],
        advisory_status="partial",
    )

    payload = client.get("/api/portfolio/open-source").get_json()
    system = next(item for item in payload["systems"] if item["id"] == app_id)

    assert system["advisory_status"] == "partial"
    assert system["advisory_coverage_complete"] is False
    assert system["advisory_checked_at"] == "2026-12-07T00:00:00+00:00"
    assert payload["totals"]["advisory_incomplete"] == 1


def test_open_source_portfolio_aggregates_license_policy_outcomes(client, tmp_path):
    from backend.storage import portfolio_settings

    portfolio_settings.save("license_policy", {
        "version": 1,
        "default": "allow",
        "rules": [
            {
                "id": "deny-blocked-package", "scope": "package", "target": "npm:blocked-lib",
                "outcome": "deny", "packages": ["blocked-lib"],
                "reason": "This dependency is prohibited by portfolio policy.",
            },
            {
                "id": "review-unknown-package", "scope": "package", "target": "npm:unknown-lib",
                "outcome": "review", "packages": ["unknown-lib"],
                "reason": "Confirm the licence evidence before distribution.",
            },
        ],
        "exceptions": [],
    })
    _ingest(
        client,
        tmp_path,
        "acme/policy",
        [_dependency("blocked-lib", "1.0.0"), _dependency("unknown-lib", "1.0.0")],
    )
    payload = client.get("/api/portfolio/open-source").get_json()
    system = payload["systems"][0]
    blocked = next(item for item in payload["libraries"] if item["name"] == "blocked-lib")

    assert system["license_policy_violations"] == 1
    assert system["license_policy_reviews"] == 1
    assert blocked["license_policy_status"] == "violation"
    assert blocked["license_policy_violations"] == 1
    assert payload["totals"]["license_policy_violations"] == 1
    assert payload["totals"]["license_policy_reviews"] == 1


def test_supported_platform_scans_are_visible_when_package_inventory_is_unavailable():
    applications = [
        {
            "id": "mendix", "name": "Mendix application", "platform": "Mendix",
            "requested_url": "https://github.com/acme/mendix", "updated_at": "2026-12-01T00:00:00Z",
        },
        {
            "id": "outsystems", "name": "OutSystems application", "platform": "OutSystems",
            "requested_url": "https://github.com/acme/outsystems", "updated_at": "2026-12-02T00:00:00Z",
        },
        {
            "id": "repository", "name": "Repository application", "platform": "Repository",
            "requested_url": "https://github.com/acme/repository", "updated_at": "2026-12-03T00:00:00Z",
        },
    ]
    stored = {
        "mendix": {"repository": {}},
        "outsystems": {"repository": {}},
        "repository": {"repository": {"dependencies": []}},
    }

    overview = open_source_overview(applications, stored.get)
    systems = {system["id"]: system for system in overview["systems"]}

    assert set(systems) == {"mendix", "outsystems", "repository"}
    assert systems["mendix"]["component_inventory_status"] == "not_provided"
    assert systems["outsystems"]["component_inventory_status"] == "not_provided"
    assert systems["repository"]["component_inventory_status"] == "available"
    assert overview["totals"]["inventory_unavailable"] == 2
    assert overview["libraries"] == []


def _assert_usage_scan_source(usage, application_id):
    assert usage["system_id"] == application_id
    assert len(usage["system_key"]) == 16
    assert usage["scan_id"] == application_id
    assert usage["manifest"] == "package.json"
    assert usage["line"] == 9
    assert usage["scan_date"]
    assert usage["detected_version"] == "4.17.15"
    assert usage["declared_spec"] == ""
    assert usage["dependency_path"] == "unknown"


def _assert_usage_freshness_and_licence(usage):
    assert usage["update_status"] == "behind"
    assert usage["behind"] == {"major": 0, "minor": 0, "patch": 6}
    assert usage["advisory_status"] == "available"
    assert usage["advisory_checked_at"] == "2026-12-07T00:00:00+00:00"
    assert usage["advisory_details"][0]["minimum_fix"] == "4.17.19"
    assert usage["advisory_details"][0]["source_url"] == LODASH_ADVISORY["url"]
    assert usage["license_provenance"]["source"] == "package.json"


def test_component_usage_preserves_scan_provenance_and_upgrade_lag(client, tmp_path):
    dependency = _dependency(
        "lodash",
        "4.17.15",
        manifest="package.json",
        line=9,
        vulnerabilities=[LODASH_ADVISORY["id"]],
        license_provenance={
            "source": "package.json",
            "observed_at": "2026-12-06T00:00:00Z",
        },
    )
    application_id = _ingest(
        client, tmp_path, "acme/provenance", [dependency], advisories=[LODASH_ADVISORY]
    )
    payload = client.get("/api/portfolio/open-source").get_json()
    usage = payload["libraries"][0]["usages"][0]

    _assert_usage_scan_source(usage, application_id)
    _assert_usage_freshness_and_licence(usage)


def test_update_status_distinguishes_current_from_unknown(client, tmp_path):
    _ingest(
        client,
        tmp_path,
        "acme/update-status",
        [
            _dependency("current-lib", "1.0.0", freshness={
                "latest": "1.0.0", "behind": {"major": 0, "minor": 0, "patch": 0},
            }),
            _dependency("unknown-lib", "1.0.0", freshness={}),
            _dependency("range-lib", "", spec="^1.0.0", freshness={
                "latest": "2.0.0", "behind": {"major": 0, "minor": 0, "patch": 0},
            }),
        ],
    )

    libraries = {
        library["name"]: library
        for library in client.get("/api/portfolio/open-source").get_json()["libraries"]
    }

    assert libraries["current-lib"]["update_status"] == "current"
    assert libraries["unknown-lib"]["update_status"] == "unknown"
    assert libraries["range-lib"]["update_status"] == "unknown"
    assert libraries["range-lib"]["versions"] == []
    assert libraries["range-lib"]["declared_specs"] == ["^1.0.0"]


def test_aggregated_library_keeps_unknown_licence_usages_visible(client, tmp_path):
    _ingest(client, tmp_path, "acme/known", [
        _dependency("shared-lib", "1.0.0", license_spdx="MIT", license_category="permissive")
    ])
    _ingest(client, tmp_path, "acme/unknown", [
        _dependency("shared-lib", "1.0.0", license_spdx="", license_category="unknown", license_provenance={})
    ])

    library = client.get("/api/portfolio/open-source").get_json()["libraries"][0]

    assert library["license_category"] == "unknown"
    assert library["license_unknown_usages"] == 1
    assert {usage["license_category"] for usage in library["usages"]} == {"permissive", "unknown"}


def test_partial_dependency_inventory_is_not_reported_as_complete(client, tmp_path):
    application_id = _ingest(
        client,
        tmp_path,
        "acme/partial-inventory",
        [_dependency("known-lib", "1.0.0")],
        scan_metadata={"status": "partial", "unsupported_manifests": 2},
    )

    payload = client.get("/api/portfolio/open-source").get_json()
    system = next(item for item in payload["systems"] if item["id"] == application_id)

    assert system["component_inventory_status"] == "partial"
    assert system["component_inventory_unsupported_manifests"] == 2
    assert "unsupported manifest" in system["component_inventory_note"]
    assert payload["totals"]["inventory_unavailable"] == 1
