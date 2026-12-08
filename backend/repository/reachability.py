"""
Import-level reachability: whether the project's own code imports a
dependency at all.

This is deliberately coarse. A package that is never imported cannot
have its vulnerable functions called from first-party code (it may still
be loaded by another dependency), so advisories against it are lowered
in confidence rather than dropped. Function-level call-graph analysis is
not attempted.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from backend.repository import reachability_native as native
from backend.repository.manifests import Dependency, iter_files, normalize_package
from backend.repository.versions import (
    CARGO,
    COCOAPODS,
    GO,
    MAVEN,
    NPM,
    NUGET,
    PUB,
    PYPI,
    SWIFT,
)

IMPORTED = "imported"
NOT_IMPORTED = "not-imported"
TRANSITIVE = "transitive"
UNKNOWN = "unknown"

# Distributions whose import name differs from the package name.
PYTHON_IMPORT_NAMES = {
    "beautifulsoup4": ["bs4"],
    "pyyaml": ["yaml"],
    "pillow": ["PIL"],
    "scikit-learn": ["sklearn"],
    "python-dateutil": ["dateutil"],
    "python-dotenv": ["dotenv"],
    "pyjwt": ["jwt"],
    "psycopg2-binary": ["psycopg2"],
    "opencv-python": ["cv2"],
    "protobuf": ["google.protobuf", "google"],
    "pyopenssl": ["OpenSSL"],
    "dnspython": ["dns"],
    "attrs": ["attr", "attrs"],
    "msgpack-python": ["msgpack"],
    "pymysql": ["pymysql"],
    "typing-extensions": ["typing_extensions"],
    "charset-normalizer": ["charset_normalizer"],
    "google-api-python-client": ["googleapiclient"],
    "pycryptodome": ["Crypto"],
    "kafka-python": ["kafka"],
    "markdown": ["markdown"],
}

# Packages that are tools or plugins, used without being imported.
TOOLING = frozenset(
    {"gunicorn", "uvicorn", "pytest", "coverage", "tox", "ruff", "black", "flake8",
     "mypy", "pip", "setuptools", "wheel", "eslint", "prettier", "typescript",
     "nodemon", "webpack", "webpack-cli", "vite", "jest", "mocha", "babel-core"}
)

_JS_IMPORT = re.compile(
    r"""(?:require\(\s*|import\(\s*|from\s+|import\s+)['"]([^'"./][^'"]*)['"]"""
)


def _python_modules(root: Path) -> set[str]:
    modules: set[str] = set()

    for path in iter_files(root):
        if path.suffix == ".py":
            modules.update(_python_file_modules(path))

    return modules


def _python_file_modules(path: Path) -> set[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (SyntaxError, ValueError):
        return set()

    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.update(_module_prefixes(alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            modules.update(_module_prefixes(node.module))
    return modules


def _module_prefixes(module: str) -> set[str]:
    parts = module.split(".")
    return {".".join(parts[: index + 1]) for index in range(len(parts))}


def _js_packages(root: Path) -> set[str]:
    packages: set[str] = set()

    for path in iter_files(root):
        if path.suffix not in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"):
            continue

        for match in _JS_IMPORT.finditer(path.read_text(encoding="utf-8", errors="replace")):
            specifier = match.group(1)
            parts = specifier.split("/")
            packages.add("/".join(parts[:2]) if specifier.startswith("@") else parts[0])

    return packages


def _go_imports(root: Path) -> set[str]:
    imports: set[str] = set()

    for path in iter_files(root):
        if path.suffix == ".go":
            imports.update(re.findall(r'"([\w.-]+\.[\w.-]+/[^"]+)"', path.read_text(encoding="utf-8", errors="replace")))

    return imports


NATIVE_COLLECTORS = {
    "dotnet": native.dotnet_namespaces,
    "jvm": native.jvm_imports,
    "rust": native.rust_crates,
    "dart": native.dart_packages,
    "apple": native.apple_modules,
}

NATIVE_MATCHERS = {
    NUGET: ("dotnet", native.nuget_reachable),
    MAVEN: ("jvm", native.maven_reachable),
    CARGO: ("rust", native.cargo_reachable),
    PUB: ("dart", native.pub_reachable),
    SWIFT: ("apple", native.swift_reachable),
    COCOAPODS: ("apple", native.pod_reachable),
}



def _python_candidates(name: str) -> tuple[str, ...]:
    return tuple(PYTHON_IMPORT_NAMES.get(name) or (
        name.replace("-", "_"),
        name.removeprefix("python-").replace("-", "_"),
        name.replace("-", "."),
    ))


def _python_symbols(source: str) -> list[tuple[str, int]]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    symbols = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            symbols.extend((alias.name, node.lineno) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            symbols.append((node.module, node.lineno))
    return symbols


def _matches_python_candidate(symbol: str, candidate: str) -> bool:
    return symbol == candidate or symbol.startswith(candidate + ".")


def _python_references(source: str, name: str) -> list[tuple[str, int]]:
    candidates = _python_candidates(name)
    symbols = _python_symbols(source)
    return [
        (symbol, line)
        for symbol, line in symbols
        if any(_matches_python_candidate(symbol, candidate) for candidate in candidates)
    ]

def _javascript_references(source: str, name: str) -> list[tuple[str, int]]:
    matched = []
    for match in _JS_IMPORT.finditer(source):
        specifier = match.group(1)
        parts = specifier.split("/")
        package = "/".join(parts[:2]) if specifier.startswith("@") else parts[0]
        if package == name:
            matched.append((specifier, source.count("\n", 0, match.start()) + 1))
    return matched


def _go_references(source: str, package: str) -> list[tuple[str, int]]:
    pattern = re.compile(r'"([\w.-]+\.[\w.-]+/[^"]+)"')
    return [
        (match.group(1), source.count("\n", 0, match.start()) + 1)
        for match in pattern.finditer(source)
        if match.group(1) == package or match.group(1).startswith(package + "/")
    ]


def _native_pattern(kind: str, path: Path):
    patterns = {
        "dotnet": (native._DOTNET_IMPORT, native.DOTNET_SUFFIXES),
        "jvm": (native._JVM_IMPORT, native.JVM_SUFFIXES),
        "rust": (native._RUST_PATH, (".rs",)),
        "dart": (native._DART_IMPORT, (".dart",)),
        "apple": (native._SWIFT_IMPORT, (".swift",)),
    }
    if kind == "apple" and path.suffix != ".swift":
        return native._OBJC_IMPORT, (".m", ".mm", ".h")
    return patterns[kind]


def _native_package_name(dependency: Dependency) -> str:
    if dependency.ecosystem == CARGO and dependency.alias:
        return dependency.alias
    return dependency.name


def _native_references(path: Path, source: str, dependency: Dependency) -> list[tuple[str, int]]:
    kind, matcher = NATIVE_MATCHERS[dependency.ecosystem]
    pattern, suffixes = _native_pattern(kind, path)
    if path.suffix not in suffixes:
        return []
    return _collect_native_matches(
        source, pattern, matcher, _native_package_name(dependency), kind
    )


def _collect_native_matches(source: str, pattern, matcher, package: str, kind: str) -> list[tuple[str, int]]:
    matched = []
    for match in pattern.finditer(source):
        symbol = next((group for group in match.groups() if group), "")
        candidate = symbol.lower() if kind == "apple" else symbol
        if candidate and matcher(package, {candidate}) is True:
            matched.append((symbol, source.count("\\n", 0, match.start()) + 1))
    return matched

class ReachabilityIndex:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._python: set[str] | None = None
        self._js: set[str] | None = None
        self._go: set[str] | None = None
        self._native: dict[str, set[str]] = {}

    @property
    def python(self) -> set[str]:
        if self._python is None:
            self._python = _python_modules(self.root)
        return self._python

    @property
    def js(self) -> set[str]:
        if self._js is None:
            self._js = _js_packages(self.root)
        return self._js

    @property
    def go(self) -> set[str]:
        if self._go is None:
            self._go = _go_imports(self.root)
        return self._go

    def _imports(self, kind: str) -> set[str]:
        if kind not in self._native:
            self._native[kind] = NATIVE_COLLECTORS[kind](self.root)
        return self._native[kind]

    def _found(self, dependency: Dependency, name: str) -> bool | None:
        if dependency.ecosystem == PYPI:
            return self._python_reachable(name)
        if dependency.ecosystem == NPM:
            return None if name.startswith("@types/") else self._javascript_reachable(name)
        if dependency.ecosystem == GO:
            return self._go_reachable(dependency.name)
        if dependency.ecosystem in NATIVE_MATCHERS:
            kind, matcher = NATIVE_MATCHERS[dependency.ecosystem]
            name = dependency.alias if dependency.ecosystem == CARGO and dependency.alias else dependency.name
            return matcher(name, self._imports(kind))
        return None

    def status(self, dependency: Dependency) -> str:
        name = normalize_package(dependency.ecosystem, dependency.name)

        found = None if name in TOOLING else self._found(dependency, name)
        if found is None:
            return UNKNOWN
        if found:
            return IMPORTED

        return NOT_IMPORTED if dependency.direct else TRANSITIVE

    def evidence(self, dependency: Dependency) -> dict[str, object]:
        """Return explainable static-import evidence without overstating runtime use."""
        status = self.status(dependency)
        name = normalize_package(dependency.ecosystem, dependency.name)
        matches = self._matching_references(dependency, name)
        unknown_reason = None
        if status == UNKNOWN:
            if name in TOOLING:
                unknown_reason = "tooling_dependency_not_imported_directly"
            elif dependency.ecosystem == NPM and name.startswith("@types/"):
                unknown_reason = "type_declarations_do_not_have_runtime_imports"
            elif dependency.ecosystem in NATIVE_MATCHERS:
                unknown_reason = "ecosystem_mapping_is_ambiguous_or_not_supported_for_this_package"
            else:
                unknown_reason = "unsupported_or_insufficient_static_import_evidence"
        return {
            "status": status,
            "method": "static-import-analysis",
            "matches": matches,
            "unknown_reason": unknown_reason,
            "limitations": [
                "Import evidence does not prove that vulnerable code executes at runtime.",
                "No match does not exclude reflection, framework discovery, plugins, or transitive loading.",
            ],
        }

    def _matching_references(self, dependency: Dependency, name: str) -> list[dict[str, object]]:
        references = []
        for path in iter_files(self.root):
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            matched = self._references_for_file(path, source, dependency, name)
            for symbol, line in matched:
                references.append({"path": path.relative_to(self.root).as_posix(), "line": line, "symbol": symbol})
        return references

    def _references_for_file(self, path: Path, source: str, dependency: Dependency, name: str):
        ecosystem = dependency.ecosystem
        if ecosystem == PYPI and path.suffix == ".py":
            return _python_references(source, name)
        if ecosystem == NPM and path.suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"):
            return _javascript_references(source, name)
        if ecosystem == GO and path.suffix == ".go":
            return _go_references(source, dependency.name)
        if ecosystem in NATIVE_MATCHERS:
            return _native_references(path, source, dependency)
        return []

    def _python_reachable(self, name: str) -> bool:
        candidates = PYTHON_IMPORT_NAMES.get(name) or [
            name.replace("-", "_"),
            name.removeprefix("python-").replace("-", "_"),
            name.replace("-", "."),
        ]
        return any(candidate in self.python for candidate in candidates)

    def _javascript_reachable(self, name: str) -> bool:
        return name in self.js

    def _go_reachable(self, package: str) -> bool:
        return any(
            path == package or path.startswith(package + "/")
            for path in self.go
        )
