from backend.repository.ingest import application_from_report
from backend.repository.maintainability import (
    component_of,
    gini,
    maintainability_rating,
    stars,
)
from backend.repository.quality import FunctionMetrics, QualityReport, analyse_quality
from backend.repository.scanner import scan_repository
from backend.repository.units import Unit, brace_units, import_targets


def test_stars_cross_each_band_at_its_threshold():
    thresholds = (3, 5, 10, 20)

    assert stars(0, thresholds) == 5.5
    assert stars(3, thresholds) == 4.5
    assert stars(10, thresholds) == 2.5
    assert stars(500, thresholds) == 0.5


def test_brace_units_measure_size_complexity_and_parameters():
    source = """
class Cart {
    public int total(List<Item> items, int discount, boolean member) {
        int sum = 0;
        for (Item item : items) {
            if (item.active && member) { sum += item.price; }
        }
        return sum - discount;
    }
}

function render(a, b) {
    return a ? b : "{";
}
"""
    units = {unit.name: unit for unit in brace_units("Cart.java", source)}

    assert units["total"].parameters == 3
    assert units["total"].complexity == 4
    assert units["total"].lines == 7
    assert units["render"].parameters == 2
    assert "if" not in units and "for" not in units


def test_typed_parameters_do_not_end_the_unit():
    source = """
function f(a: {x: number}, b: {y: string}) {
    if (a.x) {
        return 1;
    }
    return 0;
}
"""
    (unit,) = brace_units("f.ts", source)

    assert (unit.name, unit.lines, unit.complexity, unit.parameters) == ("f", 6, 2, 2)


def test_expression_arrows_do_not_swallow_the_next_function():
    source = """
const increment = (x) => x + 1
function calculate(y) {
    if (y) { return y; }
    return 0;
}
"""
    units = {unit.name: unit for unit in brace_units("m.js", source)}

    assert "increment" not in units
    assert (units["calculate"].line, units["calculate"].lines, units["calculate"].complexity) == (3, 4, 2)


def test_imports_resolve_to_repository_files():
    known = {"pkg/a.py", "pkg/b.py", "pkg/__init__.py", "web/app.js", "web/util/index.js"}

    assert import_targets("pkg/a.py", "from .b import x\nimport pkg\nimport os\n", "Python", known) == {"pkg/b.py", "pkg/__init__.py"}
    assert import_targets("web/app.js", "import u from './util';\nconst r = require('react');\n", "JavaScript", known) == {"web/util/index.js"}


def test_component_balance_inputs():
    assert component_of("src/orders/api.py") == "src/orders"
    assert component_of("backend/app.py") == "backend"
    assert component_of("setup.py") == "(root)"
    assert gini([10, 10, 10]) == 0
    assert gini([1, 1, 98]) > 0.6


def test_simple_units_rate_well_and_large_complex_units_rate_badly():
    file_lines = {"a/x.py": 400, "b/y.py": 400}
    small = [Unit("a/x.py", f"f{index}", index, 8, 2, 1) for index in range(50)]
    large = [Unit("a/x.py", f"g{index}", index, 120, 30, 8) for index in range(50)]

    good = maintainability_rating(small, file_lines, 0, {})
    bad = maintainability_rating(large, file_lines, 200, {})

    assert good["rating"] > 4.5
    assert bad["rating"] < 3
    assert good["properties"]["module_coupling"] is None
    unresolved = maintainability_rating(small, file_lines, 0, {"a/x.py": set(), "b/y.py": set()})
    assert unresolved["properties"]["module_coupling"] is None
    assert bad["properties"]["unit_size"]["profile"]["very_high"] == 100.0


def _refactoring_plan_fixture():
    functions = [
        FunctionMetrics("app.py", "large", 1, 40, 26, 0, 0),
        FunctionMetrics("app.py", "small", 50, 20, 11, 0, 0),
        FunctionMetrics("app.py", "simple", 80, 40, 2, 0, 0),
        FunctionMetrics("tests/test_app.py", "test_large", 1, 50, 30, 0, 0),
    ]
    quality = QualityReport(
        functions=functions,
        file_lines={"app.py": 100, "tests/test_app.py": 50},
    )
    return functions, quality, quality.refactoring_plan()


def test_refactoring_plan_includes_only_eligible_functions():
    _, _, plan = _refactoring_plan_fixture()

    assert {item["name"] for item in plan["candidates"]} == {"large", "small"}
    assert plan["effort_minutes"] == sum(
        item["effort_minutes"] for item in plan["candidates"]
    )


def test_refactoring_plan_gain_matches_recomputed_rating():
    functions, quality, plan = _refactoring_plan_fixture()
    baseline = quality.maintainability()["properties"]
    rated = sum(value is not None for value in baseline.values())
    baseline_rating = baseline["unit_complexity"]["rating"]

    for candidate in plan["candidates"]:
        units = [
            Unit(
                item.path,
                item.name,
                item.line,
                item.lines,
                5 if item.name == candidate["name"] else item.cyclomatic,
                item.parameters,
            )
            for item in functions
        ]
        projected = maintainability_rating(
            units, quality.file_lines, 0, {}
        )["properties"]["unit_complexity"]["rating"]
        expected = round(max(0, projected - baseline_rating) / rated, 4)
        assert candidate["estimated_gain"] == expected


def test_refactoring_plan_ranks_by_gain_per_effort():
    _, _, plan = _refactoring_plan_fixture()
    efficiencies = [
        item["estimated_gain"] / item["effort_minutes"]
        for item in plan["candidates"]
    ]

    assert efficiencies == sorted(efficiencies, reverse=True)

def test_refactoring_plan_survives_report_ingestion(tmp_path):
    source = "def complex_function(x):\n" + "".join(f"    if x == {i}:\n        return {i}\n" for i in range(8)) + "    return 0\n"
    (tmp_path / "app.py").write_text(source)
    report = scan_repository(tmp_path, {"name": "acme/app"})
    application, _ = application_from_report(report)
    assert report["quality"]["refactoring"]["candidates"][0]["name"] == "complex_function"
    assert application.repository["quality"]["refactoring"] == report["quality"]["refactoring"]


def test_repository_report_carries_the_rating(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("from app import util\n\ndef main(a):\n    return util.run(a)\n")
    (tmp_path / "app" / "util.py").write_text("def run(a):\n    if a:\n        return 1\n    return 0\n")
    (tmp_path / "web.js").write_text("function go(x) {\n  return x || 1;\n}\n")

    assert analyse_quality(tmp_path).maintainability()["units"] == 3

    report = scan_repository(tmp_path, {"name": "acme/app"})
    application, _ = application_from_report(report)

    assert 0.5 <= report["maintainability"]["rating"] <= 5.5
    assert application.repository["maintainability"] == report["maintainability"]



def test_hotspots_exclude_test_files_and_configured_test_patterns():
    report = QualityReport(
        functions=[
            FunctionMetrics("src/service.py", "production", 1, 80, 30, 0, 2),
            FunctionMetrics("tests/test_service.py", "test_file", 1, 90, 35, 0, 1),
            FunctionMetrics("specs/service_spec.py", "spec_file", 1, 85, 32, 0, 1),
        ],
        test_path_patterns=("specs/**",),
    )

    assert [item["name"] for item in report.hotspots()] == ["production"]


def test_hotspots_exclude_test_functions_inside_production_files():
    report = QualityReport(
        functions=[
            FunctionMetrics("src/service.py", "production", 1, 80, 30, 0, 2),
            FunctionMetrics("src/service.py", "test_generated_case", 100, 90, 35, 0, 1),
        ],
        test_functions={("src/service.py", 100)},
    )

    assert [item["name"] for item in report.hotspots()] == ["production"]


def test_refactoring_plan_does_not_reintroduce_test_hotspots():
    report = QualityReport(
        functions=[
            FunctionMetrics("src/service.py", "production", 1, 80, 30, 0, 2),
            FunctionMetrics("tests/test_service.py", "test_file", 1, 90, 35, 0, 1),
            FunctionMetrics("src/service.py", "test_generated_case", 100, 90, 35, 0, 1),
        ],
        file_lines={"src/service.py": 180, "tests/test_service.py": 90},
        test_functions={("src/service.py", 100)},
    )

    assert {item["name"] for item in report.refactoring_plan()["candidates"]} == {"production"}
