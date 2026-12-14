"""
Maintainability metrics for first-party source code.

Python is analysed through its syntax tree (complexity, size, unused
names, unreachable statements, docstrings, annotations). Other languages
get language-neutral measures: size, branch density and duplication.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from backend.repository.code_issues import is_test_path
from backend.repository.maintainability import (
    UNIT_COMPLEXITY,
    maintainability_rating,
    stars,
)
from backend.repository.manifests import iter_files
from backend.repository.units import BRACE_LANGUAGES, Unit, brace_units, import_targets

SOURCE_SUFFIXES = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java", ".kt": "Kotlin",
    ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".scala": "Scala",
    ".swift": "Swift", ".rs": "Rust", ".c": "C", ".cpp": "C++", ".h": "C",
}

MAX_SOURCE_BYTES = 1024 * 1024

COMPLEXITY_WARNING = 10
COMPLEXITY_HIGH = 20
COGNITIVE_WARNING = 15
FUNCTION_LINES = 60
PARAMETERS = 6
CLASS_METHODS = 25
CLASS_LINES = 600
FILE_LINES = 1000
DUPLICATE_WINDOW = 8
MAX_DUPLICATE_BLOCKS = 50

_BRANCH = re.compile(r"\b(if|for|while|case|catch|elif|unless|until)\b|&&|\|\||\?\s*[^:?]+:")
_COMMENT_LINE = re.compile(r"^\s*(#|//|/\*|\*|--)")


@dataclass
class Issue:
    rule_id: str
    path: str
    line: int
    symbol: str = ""
    message: str = ""
    metric: float | None = None
    end_line: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FunctionMetrics:
    path: str
    name: str
    line: int
    lines: int
    cyclomatic: int
    cognitive: int
    parameters: int


@dataclass
class QualityReport:
    files: int = 0
    code_lines: int = 0
    languages: dict[str, int] = field(default_factory=dict)
    functions: list[FunctionMetrics] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    duplicated_lines: int = 0
    documented: int = 0
    documentable: int = 0
    annotated: int = 0
    annotatable: int = 0
    has_readme: bool = False
    api_specs: list[str] = field(default_factory=list)
    has_web_api: bool = False
    brace_units: list[Unit] = field(default_factory=list)
    file_lines: dict[str, int] = field(default_factory=dict)
    import_sources: dict[str, tuple[str, str]] = field(default_factory=dict)
    test_path_patterns: tuple[str, ...] = ()
    test_functions: set[tuple[str, int]] = field(default_factory=set)

    def maintainability(self) -> dict[str, Any]:
        units = [
            Unit(item.path, item.name, item.line, item.lines, item.cyclomatic, item.parameters)
            for item in self.functions
        ] + self.brace_units
        known = set(self.import_sources)
        imports = {
            path: import_targets(path, text, language, known)
            for path, (language, text) in self.import_sources.items()
        }
        return maintainability_rating(units, self.file_lines, self.duplicated_lines, imports)

    def metrics(self) -> dict[str, Any]:
        return {
            "files": self.files,
            "code_lines": self.code_lines,
            "languages": self.languages,
            **self._complexity_metrics(),
            "duplicated_lines": self.duplicated_lines,
            **self._coverage_metrics(),
            "has_readme": self.has_readme,
            "api_specs": self.api_specs,
            "has_web_api": self.has_web_api,
            "technical_debt_minutes": technical_debt_minutes(self.issues),
        }

    def _complexity_metrics(self) -> dict[str, Any]:
        complexities = [function.cyclomatic for function in self.functions]
        lines_in_complex = sum(
            function.lines
            for function in self.functions
            if function.cyclomatic > COMPLEXITY_WARNING
        )
        function_lines = sum(function.lines for function in self.functions) or 1
        return {
            "functions": len(self.functions),
            "average_complexity": (
                round(sum(complexities) / len(complexities), 2)
                if complexities
                else 0
            ),
            "max_complexity": max(complexities, default=0),
            "complex_functions": sum(
                1 for value in complexities if value > COMPLEXITY_WARNING
            ),
            "complex_code_ratio": (
                round(lines_in_complex / function_lines, 4)
                if self.functions
                else 0
            ),
        }

    def _coverage_metrics(self) -> dict[str, Any]:
        return {
            "duplication_ratio": (
                round(self.duplicated_lines / self.code_lines, 4)
                if self.code_lines
                else 0
            ),
            "docstring_coverage": (
                round(self.documented / self.documentable, 4)
                if self.documentable
                else None
            ),
            "type_annotation_coverage": (
                round(self.annotated / self.annotatable, 4)
                if self.annotatable
                else None
            ),
        }

    def hotspots(self, limit: int = 10) -> list[dict[str, Any]]:
        production = (
            item for item in self.functions
            if not is_test_path(item.path)
            and not _matches_test_pattern(item.path, self.test_path_patterns)
            and (item.path, item.line) not in self.test_functions
        )
        ranked = sorted(production, key=lambda item: (-item.cyclomatic, -item.lines))
        return [asdict(item) for item in ranked[:limit]]

    def refactoring_plan(self) -> dict[str, Any]:
        units = _refactoring_units(self)
        total = sum(unit.lines for unit in units)
        properties = self.maintainability()["properties"]
        complexity = properties.get("unit_complexity")
        rated_count = sum(value is not None for value in properties.values())
        candidates = _refactoring_candidates(self, units, total, complexity, rated_count)
        candidates.sort(key=_refactoring_sort_key)
        return {
            "candidates": candidates,
            "effort_minutes": sum(item["effort_minutes"] for item in candidates),
        }


def _refactoring_units(report: QualityReport) -> list[Unit]:
    python_units = [
        Unit(item.path, item.name, item.line, item.lines, item.cyclomatic, item.parameters)
        for item in report.functions
    ]
    return python_units + report.brace_units


def _refactoring_shares(units: list[Unit]) -> list[int]:
    return [
        sum(unit.lines for unit in units if unit.complexity > bound)
        for bound in UNIT_COMPLEXITY.bounds
    ]


def _projected_complexity_rating(
    item: dict[str, Any], shares: list[int], total_lines: int
) -> float:
    after = [
        round(
            100 * (share - (item["lines"] if item["cyclomatic"] > bound else 0))
            / total_lines,
            1,
        )
        for share, bound in zip(shares, UNIT_COMPLEXITY.bounds)
    ]
    ratings = [
        stars(percent, [limit[index] for limit in UNIT_COMPLEXITY.limits])
        for index, percent in enumerate(after)
    ]
    return round(min(ratings), 1)


def _refactoring_candidate(
    item: dict[str, Any], shares: list[int], total_lines: int,
    baseline_rating: float, rated_count: int,
) -> dict[str, Any]:
    projected = _projected_complexity_rating(item, shares, total_lines)
    gain = round(max(0.0, projected - baseline_rating) / rated_count, 4)
    minutes = DEBT_MINUTES["REPO-MNT-001"] * max(
        1, (item["cyclomatic"] - 5 + 9) // 10
    )
    return {
        "name": item["name"],
        "path": item["path"],
        "line": item["line"],
        "cyclomatic": item["cyclomatic"],
        "estimated_gain": gain,
        "effort_minutes": minutes,
    }


def _refactoring_candidates(
    report: QualityReport, units: list[Unit], total: int,
    complexity: dict[str, Any] | None, rated_count: int,
) -> list[dict[str, Any]]:
    if not total or not complexity or not rated_count:
        return []
    shares = _refactoring_shares(units)
    hotspots = report.hotspots(limit=len(report.functions))
    candidates = []
    for item in hotspots:
        if item["cyclomatic"] > UNIT_COMPLEXITY.bounds[0]:
            candidates.append(
                _refactoring_candidate(
                    item, shares, total, complexity["rating"], rated_count
                )
            )
    return candidates


def _refactoring_sort_key(item: dict[str, Any]) -> tuple[float, int, str, int]:
    return (
        -item["estimated_gain"] / item["effort_minutes"],
        -item["cyclomatic"],
        item["path"],
        item["line"],
    )


def _matches_test_pattern(path: str, patterns: tuple[str, ...]) -> bool:
    return any(
        fnmatchcase(path, pattern)
        or (pattern.startswith("**/") and fnmatchcase(path, pattern[3:]))
        for pattern in patterns
    )


# Rough remediation effort per issue, in minutes, in the SQALE spirit.
DEBT_MINUTES = {
    "REPO-MNT-001": 30, "REPO-MNT-002": 20, "REPO-MNT-003": 15, "REPO-MNT-004": 60,
    "REPO-MNT-005": 2, "REPO-MNT-006": 5, "REPO-MNT-007": 5, "REPO-MNT-008": 20,
    "REPO-MNT-009": 120, "REPO-MNT-010": 120, "REPO-MNT-011": 30, "REPO-MNT-012": 120,
    "REPO-MNT-013": 30,
}


def technical_debt_minutes(issues: list[Issue]) -> int:
    return sum(DEBT_MINUTES.get(issue.rule_id, 10) for issue in issues)


# ------------------------------------------------------------- Python AST


_DECISIONS = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.Assert)


def cyclomatic_complexity(node: ast.AST) -> int:
    """McCabe complexity of one function, not counting nested functions."""

    complexity = 1

    for child in _walk_own(node):
        if isinstance(child, _DECISIONS):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += len(child.values) - 1
        elif isinstance(child, ast.comprehension):
            complexity += 1 + len(child.ifs)
        elif hasattr(ast, "match_case") and isinstance(child, ast.match_case):
            complexity += 1

    return complexity


def cognitive_complexity(node: ast.AST) -> int:
    """
    Cognitive complexity (after G. Ann Campbell): each break in linear
    flow costs one, plus one per level of nesting it sits at.
    """

    total = [0]
    _visit_cognitive(node, 0, total)
    return total[0]


def _visit_cognitive(current: ast.AST, nesting: int, total: list[int]) -> None:
    for child in ast.iter_child_nodes(current):
        points, child_nesting, recurse = _cognitive_child(
            current,
            child,
            nesting,
        )
        total[0] += points
        if recurse:
            _visit_cognitive(child, child_nesting, total)


def _cognitive_child(
    current: ast.AST,
    child: ast.AST,
    nesting: int,
) -> tuple[int, int, bool]:
    nested_scope = isinstance(
        child,
        (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
    )
    if nested_scope:
        if isinstance(child, ast.Lambda):
            return 0, nesting + 1, True
        return 0, nesting, False

    if isinstance(
        child,
        (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp),
    ):
        is_elif = _is_elif(current, child)
        return (1 if is_elif else 1 + nesting), (
            nesting if is_elif else nesting + 1
        ), True

    points = int(isinstance(child, ast.BoolOp))
    if isinstance(child, (ast.Break, ast.Continue)) and nesting > 1:
        points += 1
    return points, nesting, True


def _is_elif(current: ast.AST, child: ast.AST) -> bool:
    return (
        isinstance(current, ast.If)
        and isinstance(child, ast.If)
        and current.orelse == [child]
    )


def _walk_own(node: ast.AST):
    stack = list(ast.iter_child_nodes(node))

    while stack:
        child = stack.pop()

        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue

        yield child

        stack.extend(ast.iter_child_nodes(child))


def _span(node: ast.AST) -> int:
    end = getattr(node, "end_lineno", None) or getattr(node, "lineno", 0)

    return end - getattr(node, "lineno", 0) + 1


def _function_bindings(function: ast.AST) -> tuple[dict[str, int], set[str]]:
    stored: dict[str, int] = {}
    loaded: set[str] = set()
    declared_outer: set[str] = set()
    for child in _walk_own(function):
        if isinstance(child, (ast.Global, ast.Nonlocal)):
            declared_outer.update(child.names)
        elif isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
            stored.setdefault(child.id, child.lineno)
    for child in ast.walk(function):
        if isinstance(child, ast.Name) and not isinstance(child.ctx, ast.Store):
            loaded.add(child.id)
    return stored, loaded | declared_outer


def _binding_targets(child: ast.AST) -> list[ast.AST]:
    if isinstance(child, (ast.For, ast.AsyncFor, ast.comprehension)):
        return [child.target]
    if isinstance(child, ast.Assign):
        return [target for target in child.targets if isinstance(target, (ast.Tuple, ast.List))]
    if isinstance(child, ast.withitem) and child.optional_vars is not None:
        return [child.optional_vars]
    return []


def _unpacked_names(function: ast.AST) -> set[str]:
    return {
        name.id
        for child in ast.walk(function)
        for target in _binding_targets(child)
        for name in ast.walk(target)
        if isinstance(name, ast.Name)
    }


def _unused_locals(function: ast.AST) -> list[tuple[str, int]]:
    stored, used = _function_bindings(function)
    unpacked = _unpacked_names(function)
    return [
        (name, line)
        for name, line in stored.items()
        if name not in used
        and name not in unpacked
        and not name.startswith("_")
    ]


def _unreachable(body: list[ast.stmt]) -> list[ast.stmt]:
    found = []

    for index, statement in enumerate(body[:-1]):
        if isinstance(statement, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
            found.append(body[index + 1])
            break

    for statement in body:
        for name in ("body", "orelse", "finalbody"):
            nested = getattr(statement, name, None)

            if isinstance(nested, list) and nested and isinstance(nested[0], ast.stmt):
                found.extend(_unreachable(nested))

        for handler in getattr(statement, "handlers", []) or []:
            found.extend(_unreachable(handler.body))

    return found


def _record_python_class(
    path: str, node: ast.ClassDef, is_test: bool, report: QualityReport
) -> None:
    methods = [child for child in node.body if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))]
    span = _span(node)
    if len(methods) > CLASS_METHODS or span > CLASS_LINES:
        report.issues.append(
            Issue("REPO-MNT-004", path, node.lineno, node.name,
                  f"Class `{node.name}` has {len(methods)} methods over {span} lines.",
                  float(span), node.end_lineno or node.lineno)
        )
    if not is_test and not node.name.startswith("_"):
        report.documentable += 1
        report.documented += ast.get_docstring(node) is not None


def _record_python_function(
    path: str, node: ast.FunctionDef | ast.AsyncFunctionDef,
    is_test: bool, report: QualityReport
) -> None:
    cyclomatic = cyclomatic_complexity(node)
    cognitive = cognitive_complexity(node)
    arguments = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
    parameters = [argument for argument in arguments if argument.arg not in ("self", "cls")]
    span = _span(node)
    report.functions.append(
        FunctionMetrics(path, node.name, node.lineno, span, cyclomatic, cognitive, len(parameters))
    )
    report.issues.extend(_function_size_issues(path, node, report.functions[-1]))
    for name, line in _unused_locals(node):
        report.issues.append(
            Issue("REPO-MNT-006", path, line, name, f"Local variable `{name}` in `{node.name}` is assigned but never used.")
        )
    if not is_test and not node.name.startswith("_"):
        _count_function_documentation(node, parameters, report)


def _function_size_issues(
    path: str, node: ast.FunctionDef | ast.AsyncFunctionDef, metrics: FunctionMetrics
) -> list[Issue]:
    end = node.end_lineno or node.lineno
    checks = (
        (metrics.cyclomatic > COMPLEXITY_WARNING or metrics.cognitive > COGNITIVE_WARNING, "REPO-MNT-001",
         f"`{node.name}` has cyclomatic complexity {metrics.cyclomatic} and cognitive complexity {metrics.cognitive}.",
         metrics.cyclomatic),
        (metrics.lines > FUNCTION_LINES, "REPO-MNT-002", f"`{node.name}` is {metrics.lines} lines long.", metrics.lines),
        (metrics.parameters > PARAMETERS, "REPO-MNT-003",
         f"`{node.name}` takes {metrics.parameters} parameters.", metrics.parameters),
    )
    return [
        Issue(rule_id, path, node.lineno, node.name, message, float(metric), end)
        for exceeded, rule_id, message, metric in checks
        if exceeded
    ]


def _count_function_documentation(
    node: ast.FunctionDef | ast.AsyncFunctionDef, parameters: list[ast.arg], report: QualityReport
) -> None:
    report.documentable += 1
    report.documented += ast.get_docstring(node) is not None
    report.annotatable += 1
    report.annotated += node.returns is not None and all(
        argument.annotation is not None for argument in parameters
    )


def _analyse_python(path: str, source: str, report: QualityReport) -> None:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return
    is_test = bool(re.search(r"(^|/)(tests?|test_[^/]*|[^/]*_test)\.?", path))
    _record_python_api(source, report)
    _record_python_documentation(tree, is_test, report)
    _record_python_nodes(path, tree, is_test, report)
    _record_python_unreachable(path, tree, report)
    _record_python_imports(path, tree, report)


def _record_python_api(source: str, report: QualityReport) -> None:
    framework = re.search(r"\b(flask|fastapi|django|starlette)\b", source)
    route = re.search(r"@\w+\.(route|get|post|put|delete|api_view)", source)
    if framework and route:
        report.has_web_api = True


def _record_python_documentation(
    tree: ast.Module, is_test: bool, report: QualityReport
) -> None:
    if not is_test:
        report.documentable += 1
        report.documented += ast.get_docstring(tree) is not None


def _is_test_function(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return bool(re.match(r"^test(?:_|[A-Z]|$)", node.name) or node.name == "runTest")


def _is_test_case_class(node: ast.ClassDef) -> bool:
    named_test = node.name.startswith("Test") and any(
        isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
        and _is_test_function(child)
        for child in node.body
    )
    inherited_test_case = any(
        (isinstance(base, ast.Name) and base.id == "TestCase")
        or (isinstance(base, ast.Attribute) and base.attr == "TestCase")
        for base in node.bases
    )
    return named_test or inherited_test_case


def _record_test_class_functions(
    path: str, node: ast.ClassDef, report: QualityReport
) -> None:
    if _is_test_case_class(node):
        report.test_functions.update(
            (path, child.lineno)
            for child in ast.walk(node)
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
        )


def _record_python_class_node(
    path: str, node: ast.ClassDef, is_test: bool, report: QualityReport
) -> None:
    _record_python_class(path, node, is_test, report)
    _record_test_class_functions(path, node, report)


def _record_python_function_node(
    path: str,
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    is_test: bool,
    report: QualityReport,
) -> None:
    if _is_test_function(node):
        report.test_functions.update(
            (path, child.lineno)
            for child in ast.walk(node)
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
    _record_python_function(path, node, is_test, report)


def _record_python_nodes(
    path: str, tree: ast.Module, is_test: bool, report: QualityReport
) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            _record_python_class_node(path, node, is_test, report)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _record_python_function_node(path, node, is_test, report)


def _record_python_unreachable(
    path: str, tree: ast.Module, report: QualityReport
) -> None:
    for statement in _unreachable(tree.body):
        report.issues.append(
            Issue(
                "REPO-MNT-007",
                path,
                statement.lineno,
                "",
                "Statement can never run: it follows a return, raise, break or continue.",
            )
        )


def _record_python_imports(
    path: str, tree: ast.Module, report: QualityReport
) -> None:
    if not path.endswith("__init__.py"):
        _unused_imports(path, tree, report)

def _unused_imports(path: str, tree: ast.Module, report: QualityReport) -> None:
    imported = _imported_names(tree)
    used = _used_names(tree)

    for name, line in imported.items():
        if name not in used:
            report.issues.append(Issue("REPO-MNT-005", path, line, name, f"`{name}` is imported but never used."))


def _import_bindings(node: ast.stmt) -> list[str]:
    if isinstance(node, ast.Import):
        return [(alias.asname or alias.name).split(".")[0] for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.module != "__future__":
        return [alias.asname or alias.name for alias in node.names if alias.name != "*"]
    return []


def _imported_names(tree: ast.Module) -> dict[str, int]:
    return {name: node.lineno for node in tree.body for name in _import_bindings(node)}


def _used_names(tree: ast.Module) -> set[str]:
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            root = node
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name):
                used.add(root.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # Names referenced from string annotations and __all__.
            used.update(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", node.value))
    return used



# ---------------------------------------------------- language-neutral


def _analyse_generic(path: str, lines: list[str], report: QualityReport) -> None:
    branches = sum(len(_BRANCH.findall(line)) for line in lines if not _COMMENT_LINE.match(line))

    if len(lines) > FILE_LINES:
        report.issues.append(
            Issue("REPO-MNT-004", path, 1, "", f"File has {len(lines)} lines and {branches} branch points.", float(len(lines)), len(lines))
        )


def _normalised_lines(text: str) -> list[tuple[int, str]]:
    lines = []

    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()

        if not stripped or _COMMENT_LINE.match(stripped) or stripped in ("{", "}", ")", "]", "});", "end", "pass"):
            continue

        if stripped.startswith(("import ", "from ", "#include", "using ", "package ", "require")):
            continue

        lines.append((number, re.sub(r"\s+", " ", stripped)))

    return lines


def _duplicates(sources: dict[str, list[tuple[int, str]]], report: QualityReport) -> None:
    windows = _duplicate_windows(sources)
    duplicated, first_copy = _duplicate_occurrences(windows)
    report.duplicated_lines = sum(len(indexes) for indexes in duplicated.values())
    _report_duplicate_blocks(sources, first_copy, report)


def _duplicate_windows(
    sources: dict[str, list[tuple[int, str]]],
) -> dict[str, list[tuple[str, int]]]:
    windows: dict[str, list[tuple[str, int]]] = {}
    for path, lines in sources.items():
        for index in range(len(lines) - DUPLICATE_WINDOW + 1):
            chunk = "\n".join(text for _, text in lines[index:index + DUPLICATE_WINDOW])
            if len(chunk) < DUPLICATE_WINDOW * 8:
                continue
            digest = hashlib.sha1(chunk.encode("utf-8"), usedforsecurity=False).hexdigest()
            windows.setdefault(digest, []).append((path, index))
    return windows


def _duplicate_occurrences(
    windows: dict[str, list[tuple[str, int]]],
) -> tuple[dict[str, set[int]], dict[tuple[str, int], tuple[str, int]]]:
    duplicated: dict[str, set[int]] = {}
    first_copy: dict[tuple[str, int], tuple[str, int]] = {}
    for occurrences in windows.values():
        if len(occurrences) < 2:
            continue
        original = occurrences[0]
        for path, index in occurrences:
            duplicated.setdefault(path, set()).update(range(index, index + DUPLICATE_WINDOW))
            if (path, index) != original:
                first_copy.setdefault((path, index), original)
    return duplicated, first_copy


def _report_duplicate_blocks(
    sources: dict[str, list[tuple[int, str]]],
    first_copy: dict[tuple[str, int], tuple[str, int]],
    report: QualityReport,
) -> None:
    reported = 0
    covered: dict[str, int] = {}
    for (path, index), (original_path, original_index) in sorted(first_copy.items()):
        if index < covered.get(path, -1) or reported >= MAX_DUPLICATE_BLOCKS:
            continue
        end = index + DUPLICATE_WINDOW
        while (path, end - DUPLICATE_WINDOW + 1) in first_copy:
            end += 1
        covered[path] = end
        lines = sources[path]
        start_line = lines[index][0]
        end_line = lines[min(end, len(lines)) - 1][0]
        original_line = sources[original_path][original_index][0]
        report.issues.append(
            Issue("REPO-MNT-008", path, start_line, "",
                  f"Lines {start_line}-{end_line} duplicate {original_path}:{original_line}.",
                  float(end - index), end_line)
        )
        reported += 1


def _inspect_quality_file(
    path: Path,
    relative: str,
    language: str,
    report: QualityReport,
    normalised: dict[str, list[tuple[int, str]]],
) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    report.files += 1
    code = _normalised_lines(text)
    report.code_lines += len(code)
    report.languages[language] = report.languages.get(language, 0) + len(code)
    normalised[relative] = code
    report.file_lines[relative] = len(code)
    if language in ("Python", "JavaScript", "TypeScript"):
        report.import_sources[relative] = (language, text)
    if language in BRACE_LANGUAGES:
        report.brace_units.extend(brace_units(relative, text))
    if language == "Python":
        _analyse_python(relative, text, report)
        if len(lines) > FILE_LINES:
            _analyse_generic(relative, lines, report)
        return
    _analyse_generic(relative, lines, report)
    if language in ("JavaScript", "TypeScript") and re.search(r"\b(express|fastify|koa)\b", text):
        report.has_web_api = True


def _coverage_findings(report: QualityReport) -> None:
    if not report.has_readme and report.files:
        report.issues.append(Issue("REPO-MNT-011", "README.md", 0, "", "The repository has no README at its root."))
    if report.has_web_api and not report.api_specs:
        report.issues.append(Issue("REPO-MNT-013", "", 0, "", "The code serves an HTTP API but no OpenAPI/Swagger specification was found."))
    metrics = report.metrics()
    ratios = (
        ("REPO-MNT-009", metrics["docstring_coverage"], report.documentable,
         "of public modules, classes and functions have a docstring."),
        ("REPO-MNT-010", metrics["type_annotation_coverage"], report.annotatable,
         "of public functions are fully type-annotated."),
    )
    for rule_id, coverage, population, subject in ratios:
        if coverage is not None and population >= 10 and coverage < 0.5:
            report.issues.append(Issue(rule_id, "", 0, "", f"Only {coverage:.0%} {subject}", coverage))


def _source_language(path: Path, root: Path, relative: str, report: QualityReport) -> str | None:
    """The language to analyse ``path`` as; records READMEs and API specs."""
    name = path.name.lower()
    if name.startswith("readme"):
        report.has_readme = report.has_readme or path.parent == root
        return None
    if re.fullmatch(r"(openapi|swagger)[^/]*\.(ya?ml|json)", name) or name.endswith((".raml", ".graphql")):
        report.api_specs.append(relative)
        return None
    language = SOURCE_SUFFIXES.get(path.suffix.lower())
    if language is None or path.stat().st_size > MAX_SOURCE_BYTES:
        return None
    if re.search(r"\.min\.(js|css)$|(^|/)(migrations|fixtures|generated)/", relative):
        return None
    return language


def analyse_quality(root: Path, test_path_patterns: tuple[str, ...] = (), exclude_paths: tuple[str, ...] = ()) -> QualityReport:
    report = QualityReport(test_path_patterns=test_path_patterns)

    normalised: dict[str, list[tuple[int, str]]] = {}

    for path in iter_files(root, exclude_paths=exclude_paths):
        relative = path.relative_to(root).as_posix()
        language = _source_language(path, root, relative, report)
        if language is not None:
            _inspect_quality_file(path, relative, language, report, normalised)

    _duplicates(normalised, report)
    _coverage_findings(report)
    return report
