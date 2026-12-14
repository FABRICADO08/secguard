from copy import deepcopy

from backend.portfolio.correlation import correlate_target_findings


def _target(target_id, target_type):
    return {
        "id": target_id,
        "type": target_type,
        "label": f"{target_type} target",
    }


def _finding(finding_id, *, cve="CVE-2026-1234", ecosystem="pypi", package="requests"):
    return {
        "id": finding_id,
        "rule_id": "REPO-VULN-001",
        "severity": "high",
        "title": f"Vulnerable dependency: {package}",
        "location": "requirements.txt",
        "platform": "Repository",
        "evidence": {
            "cve_id": cve,
            "ecosystem": ecosystem,
            "package_name": package,
        },
    }


def _same_advisory_distinct_target_candidate():
    first = _finding("finding-1")
    second = _finding("finding-2")
    original = deepcopy([first, second])
    candidates = correlate_target_findings([
        (_target("url-1", "url"), "scan-1", [first]),
        (_target("repo-1", "repository"), "scan-2", [second]),
    ])
    return first, second, original, candidates


def _assert_advisory_candidate_keeps_independent_provenance(candidate):
    assert candidate["status"] == "candidate_not_deduplicated"
    assert candidate["kind"] == "same_advisory_same_component"
    assert candidate["target_count"] == 2
    assert candidate["finding_count"] == 2
    assert {item["finding_id"] for item in candidate["members"]} == {
        "finding-1", "finding-2"
    }
    assert {item["application_id"] for item in candidate["members"]} == {
        "scan-1", "scan-2"
    }
    assert candidate["policy"].startswith("Related evidence only")


def test_same_advisory_and_component_on_distinct_targets_becomes_candidate_only():
    first, second, original, candidates = _same_advisory_distinct_target_candidate()

    assert len(candidates) == 1
    _assert_advisory_candidate_keeps_independent_provenance(candidates[0])
    assert [first, second] == original


def test_identical_findings_inside_one_target_are_not_cross_target_candidates():
    candidates = correlate_target_findings([
        (_target("repo-1", "repository"), "scan-1", [
            _finding("finding-1"),
            _finding("finding-2"),
        ]),
    ])

    assert candidates == []


def test_same_cve_for_different_packages_or_ecosystems_does_not_correlate():
    candidates = correlate_target_findings([
        (_target("repo-1", "repository"), "scan-1", [
            _finding("finding-1", package="requests", ecosystem="pypi"),
        ]),
        (_target("repo-2", "repository"), "scan-2", [
            _finding("finding-2", package="urllib3", ecosystem="pypi"),
            _finding("finding-3", package="requests", ecosystem="npm"),
        ]),
    ])

    assert candidates == []


def test_missing_stable_advisory_or_component_identity_is_not_guessed():
    finding = {
        "id": "finding-1",
        "rule_id": "MXSEC-201",
        "severity": "high",
        "title": "Microflow bypasses entity access",
    }
    candidates = correlate_target_findings([
        (_target("mendix-1", "mendix"), "scan-1", [finding]),
        (_target("mendix-2", "mendix"), "scan-2", [finding]),
    ])

    assert candidates == []


def test_advisory_normalization_is_case_insensitive_and_provenance_is_retained():
    candidates = correlate_target_findings([
        (_target("repo-1", "repository"), "scan-a", [
            _finding("finding-a", cve="cve-2026-1234", package="Requests"),
        ]),
        (_target("repo-2", "repository"), "scan-b", [
            _finding("finding-b", cve="CVE-2026-1234", package="requests"),
        ]),
    ])

    assert len(candidates) == 1
    assert candidates[0]["advisory_id"] == "CVE-2026-1234"
    assert candidates[0]["package"] == "requests"
    assert {item["target_type"] for item in candidates[0]["members"]} == {"repository"}
