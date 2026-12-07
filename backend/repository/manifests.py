"""
Find and parse dependency manifests and lockfiles in a repository.

Manifests (requirements.txt, package.json, ...) say what a project asks
for and where it is declared; lockfiles say which exact release was
resolved. Both are read so that a finding can point at the line a
developer would edit while still naming the version actually installed.
"""

from __future__ import annotations

import dataclasses
import json
import os
import posixpath
import re
import sys
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from backend.repository.dependency import (
    DEVELOPMENT,
    RUNTIME,
    Dependency,
    normalize_package,
)
from backend.repository.dependency import line_of as _line_of
from backend.repository.native_manifests import (
    parse_cargo_lock,
    parse_cargo_toml,
    parse_gradle,
    parse_gradle_catalog,
    parse_gradle_lockfile,
    parse_msbuild,
    parse_nuget_lock,
    parse_package_resolved,
    parse_package_swift,
    parse_packages_config,
    parse_podfile,
    parse_podfile_lock,
    parse_pubspec,
    parse_pubspec_lock,
)
from backend.repository.versions import (
    GO,
    MAVEN,
    NPM,
    PACKAGIST,
    PYPI,
    RUBYGEMS,
    is_exact,
)

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

SKIPPED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "bower_components",
        "site-packages",
        "__pycache__",
        "dist",
        "build",
        "vendor",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        "target",
        "obj",
        ".gradle",
        ".build",
        ".dart_tool",
        "Pods",
    }
)

MAX_MANIFEST_BYTES = 10 * 1024 * 1024
MAX_REPOSITORY_FILES = 50_000
MAX_REPOSITORY_DEPTH = 40

# Common ecosystem manifests that are not parsed yet. Never treat an unknown
# package-manager manifest as a successful empty dependency scan.
UNSUPPORTED_MANIFESTS = {
    "mix.exs": "Elixir / Mix",
    "mix.lock": "Elixir / Mix",
    "deno.json": "Deno",
    "deno.jsonc": "Deno",
    "deno.lock": "Deno",
    "bun.lock": "Bun",
    "bun.lockb": "Bun",
    "pnpm-lock.yaml": "pnpm lockfile",
    "yarn.lock": "Yarn lockfile",
    "build.sbt": "Scala / sbt",
    "Paket.lock": ".NET / Paket",
    "Pipfile": "Python / Pipenv manifest",
}


class RepositoryScanLimitError(RuntimeError):
    """The repository exceeded a documented traversal or input safety limit."""


def _walk_error(error: OSError) -> None:
    raise RepositoryScanLimitError(f"Repository traversal failed: {error.strerror or type(error).__name__}.")


_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;#]*)"
)


def iter_files(root: Path):
    """Yield files deterministically with bounded depth/count and no symlink traversal."""
    root = Path(root).resolve()
    count = 0
    for current, directories, filenames in os.walk(root, topdown=True, followlinks=False, onerror=_walk_error):
        current_path = Path(current)
        depth = len(current_path.relative_to(root).parts)
        directories[:] = sorted(
            name for name in directories
            if name not in SKIPPED_DIRECTORIES and not (current_path / name).is_symlink()
        )
        if depth >= MAX_REPOSITORY_DEPTH and directories:
            raise RepositoryScanLimitError(
                f"Repository exceeds the maximum directory depth of {MAX_REPOSITORY_DEPTH}.",
            )
        for filename in sorted(filenames):
            path = current_path / filename
            if path.is_symlink():
                continue
            count += 1
            if count > MAX_REPOSITORY_FILES:
                raise RepositoryScanLimitError(
                    f"Repository exceeds the maximum of {MAX_REPOSITORY_FILES} files.",
                )
            yield path


def _read(path: Path) -> str:
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise RepositoryScanLimitError(
            f"Manifest {path.name} exceeds the maximum size of {MAX_MANIFEST_BYTES} bytes."
        )

    return path.read_text(encoding="utf-8", errors="replace")


def _pin_from_spec(spec: str) -> str:
    match = re.fullmatch(r"\s*===?\s*([^\s,*]+)\s*", spec)

    return match.group(1) if match else ""


# ---------------------------------------------------------------- Python


def parse_requirements(text: str, manifest: str) -> list[Dependency]:
    """Parse pip requirements and retain each declaration's source line."""
    dependencies = []

    scope = DEVELOPMENT if re.search(r"dev|test|lint", manifest, re.IGNORECASE) else RUNTIME

    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #", 1)[0].strip()

        if not line or line.startswith(("#", "-", "git+", "http:", "https:")):
            continue

        match = _REQUIREMENT.match(line)

        if match is None:
            continue

        spec = match.group(3).strip()

        dependencies.append(
            Dependency(
                name=match.group(1),
                ecosystem=PYPI,
                version=_pin_from_spec(spec),
                spec=spec,
                manifest=manifest,
                line=number,
                scope=scope,
            )
        )

    return dependencies


def _pep508(requirement: str) -> tuple[str, str]:
    match = _REQUIREMENT.match(requirement)

    if match is None:
        return ("", "")

    return (match.group(1), match.group(3).strip())


def _pep508_dependencies(
    text: str, manifest: str, groups: list[tuple[str, list[Any]]]
) -> list[Dependency]:
    dependencies = []
    for scope, items in groups:
        for item in items:
            name, spec = _pep508(str(item))
            if name:
                dependencies.append(
                    Dependency(
                        name=name,
                        ecosystem=PYPI,
                        version=_pin_from_spec(spec),
                        spec=spec,
                        manifest=manifest,
                        line=_line_of(text, str(item)),
                        scope=scope,
                    )
                )
    return dependencies


def _poetry_groups(poetry: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    groups = [
        (RUNTIME, poetry.get("dependencies") or {}),
        (DEVELOPMENT, poetry.get("dev-dependencies") or {}),
    ]
    groups.extend(
        (
            RUNTIME if name == "main" else DEVELOPMENT,
            (group or {}).get("dependencies") or {},
        )
        for name, group in (poetry.get("group") or {}).items()
    )
    return groups


def _poetry_dependencies(
    text: str, manifest: str, poetry: dict[str, Any]
) -> list[Dependency]:
    dependencies = []
    for scope, table in _poetry_groups(poetry):
        for name, value in table.items():
            if name.lower() == "python":
                continue
            spec = value.get("version", "") if isinstance(value, dict) else str(value)
            dependencies.append(
                Dependency(
                    name=name,
                    ecosystem=PYPI,
                    version=spec if is_exact(spec) else _pin_from_spec(spec),
                    spec=spec,
                    manifest=manifest,
                    line=_line_of(text, f"{name} ="),
                    scope=scope,
                )
            )
    return dependencies


def parse_pyproject(text: str, manifest: str) -> list[Dependency]:
    """Read PEP 621 and Poetry dependency declarations from TOML."""
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []

    project = document.get("project") or {}

    groups: list[tuple[str, list[Any]]] = [
        (RUNTIME, list(project.get("dependencies") or []))
    ]

    for name, items in (project.get("optional-dependencies") or {}).items():
        scope = DEVELOPMENT if re.search(r"dev|test|lint|doc", name, re.IGNORECASE) else RUNTIME
        groups.append((scope, list(items or [])))

    poetry = (document.get("tool") or {}).get("poetry") or {}
    return _pep508_dependencies(text, manifest, groups) + _poetry_dependencies(
        text, manifest, poetry
    )


def parse_poetry_lock(text: str, manifest: str) -> list[Dependency]:
    """Parse locked package versions from a Poetry lockfile."""
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []

    return [
        Dependency(
            name=str(package.get("name")),
            ecosystem=PYPI,
            version=str(package.get("version") or ""),
            manifest=manifest,
            direct=False,
            scope=DEVELOPMENT if package.get("category") == "dev" else RUNTIME,
        )
        for package in document.get("package") or []
        if package.get("name")
    ]


def parse_pipfile_lock(text: str, manifest: str) -> list[Dependency]:
    """Parse locked package versions from a Pipfile lock."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return []

    dependencies = []

    for section, scope in (("default", RUNTIME), ("develop", DEVELOPMENT)):
        for name, entry in (document.get(section) or {}).items():
            version = _pin_from_spec(str((entry or {}).get("version") or ""))

            dependencies.append(
                Dependency(
                    name=name,
                    ecosystem=PYPI,
                    version=version,
                    manifest=manifest,
                    direct=False,
                    scope=scope,
                )
            )

    return dependencies


# ------------------------------------------------------------ JavaScript


def parse_package_json(text: str, manifest: str) -> list[Dependency]:
    """Parse direct runtime and development dependencies from package.json."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return []

    dependencies = []

    for section, scope in (
        ("dependencies", RUNTIME),
        ("optionalDependencies", RUNTIME),
        ("peerDependencies", RUNTIME),
        ("devDependencies", DEVELOPMENT),
    ):
        for name, spec in (document.get(section) or {}).items():
            spec = str(spec)

            dependencies.append(
                Dependency(
                    name=name,
                    ecosystem=NPM,
                    version=spec if re.fullmatch(r"\d+\.\d+\.\d+\S*", spec) else "",
                    spec=spec,
                    manifest=manifest,
                    line=_line_of(text, f'"{name}"'),
                    scope=scope,
                )
            )

    return dependencies


def parse_package_lock(text: str, manifest: str) -> list[Dependency]:
    """Parse transitive package versions from npm lockfile formats."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return []

    dependencies = []

    def add_dependency(name: str, entry: dict[str, Any]) -> None:
        dependencies.append(
            Dependency(
                name=name,
                ecosystem=NPM,
                version=str(entry.get("version") or ""),
                manifest=manifest,
                direct=False,
                scope=DEVELOPMENT if entry.get("dev") else RUNTIME,
            )
        )

    packages = document.get("packages")

    if isinstance(packages, dict):
        for location, entry in packages.items():
            if not location or "node_modules/" not in location:
                continue

            name = entry.get("name") or location.rsplit("node_modules/", 1)[1]
            add_dependency(name, entry)

        return dependencies

    def walk(tree: dict[str, Any]) -> None:
        """Traverse nested npm v1 dependency records."""
        for name, entry in tree.items():
            add_dependency(name, entry)

            walk(entry.get("dependencies") or {})

    walk(document.get("dependencies") or {})

    return dependencies


# ------------------------------------------------------- other ecosystems


def parse_go_mod(text: str, manifest: str) -> list[Dependency]:
    """Parse module requirements from a go.mod document."""
    dependencies = []

    in_block = False

    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()

        if line.startswith("require ("):
            in_block = True
            continue

        if in_block and line == ")":
            in_block = False
            continue

        if line.startswith("require "):
            line = line[len("require "):]
        elif not in_block:
            continue

        parts = line.split()

        if len(parts) >= 2:
            dependencies.append(
                Dependency(
                    name=parts[0],
                    ecosystem=GO,
                    version=parts[1],
                    spec=parts[1],
                    manifest=manifest,
                    line=number,
                    direct="// indirect" not in line,
                )
            )

    return dependencies


def parse_pom(text: str, manifest: str) -> list[Dependency]:
    """Parse Maven dependency coordinates and resolve local properties."""
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return []

    namespace = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    properties = {
        element.tag.replace(namespace, ""): (element.text or "").strip()
        for element in root.findall(f"{namespace}properties/*")
    }
    return [
        dependency
        for element in root.iter(f"{namespace}dependency")
        if (dependency := _parse_pom_dependency(element, namespace, properties, text, manifest))
    ]


def _parse_pom_dependency(
    element,
    namespace: str,
    properties: dict[str, str],
    text: str,
    manifest: str,
) -> Dependency | None:
    group = (element.findtext(f"{namespace}groupId") or "").strip()
    artifact = (element.findtext(f"{namespace}artifactId") or "").strip()
    version = (element.findtext(f"{namespace}version") or "").strip()
    scope = (element.findtext(f"{namespace}scope") or "").strip()

    reference = re.fullmatch(r"\$\{([^}]+)\}", version)

    if reference:
        version = properties.get(reference.group(1), "")

    if not group or not artifact:
        return None
    return Dependency(
        name=f"{group}:{artifact}",
        ecosystem=MAVEN,
        version=version,
        spec=version,
        manifest=manifest,
        line=_line_of(text, f"<artifactId>{artifact}</artifactId>"),
        scope=DEVELOPMENT if scope == "test" else RUNTIME,
    )


def _composer_section(
    text: str, manifest: str, section: str, scope: str
) -> list[Dependency]:
    declarations = json.loads(text).get(section) or {}
    if not isinstance(declarations, dict):
        return []
    dependencies = []
    for name, raw_spec in declarations.items():
        if name.startswith(("ext-", "lib-")):
            continue
        spec = str(raw_spec)
        dependencies.append(
            Dependency(
                name=name,
                ecosystem=PACKAGIST,
                version=spec.lstrip("v") if is_exact(spec) else "",
                spec=spec,
                manifest=manifest,
                line=_line_of(text, f'"{name}"'),
                scope=scope,
            )
        )
    return dependencies


def parse_composer_json(text: str, manifest: str) -> list[Dependency]:
    """Parse direct Composer requirements, retaining the declaration location."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(document, dict):
        return []
    return (
        _composer_section(text, manifest, "require", RUNTIME)
        + _composer_section(text, manifest, "require-dev", DEVELOPMENT)
    )


def parse_composer_lock(text: str, manifest: str) -> list[Dependency]:
    """Parse package records from a Composer lockfile."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return []

    return [
        Dependency(
            name=str(package.get("name")),
            ecosystem=PACKAGIST,
            version=str(package.get("version") or "").lstrip("v"),
            manifest=manifest,
            direct=False,
            scope=scope,
        )
        for section, scope in (("packages", RUNTIME), ("packages-dev", DEVELOPMENT))
        for package in document.get(section) or []
        if package.get("name")
    ]


_GEM_DECLARATION = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""")


def _gemfile_dependency(
    raw: str, number: int, manifest: str, development_group: bool
) -> Dependency | None:
    match = _GEM_DECLARATION.match(raw)
    unsupported_source = re.search(
        r"\b(git|github|path|branch|ref|source|platforms?)\s*:", raw
    )
    if not match or unsupported_source:
        return None
    name, spec = match.group(1), match.group(2) or ""
    scope = DEVELOPMENT if development_group or re.search(
        r"dev|test", manifest, re.IGNORECASE
    ) else RUNTIME
    return Dependency(
        name=name,
        ecosystem=RUBYGEMS,
        version=spec if is_exact(spec) else "",
        spec=spec,
        manifest=manifest,
        line=number,
        scope=scope,
    )


def parse_gemfile(text: str, manifest: str) -> list[Dependency]:
    """Parse static Bundler gem declarations; dynamic sources are reported as coverage gaps."""
    dependencies = []
    development_group = False
    group_depth = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        group = re.match(r"^group\s+(.+?)\s+do\s*$", line)
        if group:
            group_depth += 1
            development_group = development_group or bool(
                re.search(r":(?:development|test)\b", group.group(1))
            )
            continue
        if line == "end" and group_depth:
            group_depth -= 1
            development_group = development_group and group_depth > 0
            continue
        dependency = _gemfile_dependency(raw, number, manifest, development_group)
        if dependency is not None:
            dependencies.append(dependency)
    return dependencies


def _gemfile_limitations(text: str, manifest: str) -> list[dict[str, str]]:
    unsupported = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        gem_declaration = re.match(r"^gem\s+", line)
        parsed_declaration = _GEM_DECLARATION.match(raw)
        unsupported_source = re.search(
            r"\b(git|github|path|branch|ref|source|platforms?)\s*:", line
        )
        if re.match(r"^gemspec\b", line) or (
            gem_declaration and (not parsed_declaration or unsupported_source)
        ):
            unsupported.append({
                "platform": "Ruby / Bundler",
                "path": manifest,
                "reason": f"Dynamic or non-registry Gemfile declaration at line {number} is not resolved.",
            })
    return unsupported


def parse_gemfile_lock(text: str, manifest: str) -> list[Dependency]:
    """Parse resolved gem versions from a Gemfile lock."""
    dependencies = []

    in_specs = False

    for raw in text.splitlines():
        if raw.strip() == "specs:":
            in_specs = True
            continue

        if in_specs and raw and not raw.startswith(" "):
            in_specs = False

        match = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$", raw)

        if in_specs and match:
            dependencies.append(
                Dependency(
                    name=match.group(1),
                    ecosystem=RUBYGEMS,
                    version=match.group(2).split("-")[0],
                    manifest=manifest,
                    direct=False,
                )
            )

    return dependencies


PARSERS = (
    (re.compile(r"(^|/)requirements[^/]*\.(txt|in)$"), parse_requirements),
    (re.compile(r"(^|/)pyproject\.toml$"), parse_pyproject),
    (re.compile(r"(^|/)poetry\.lock$"), parse_poetry_lock),
    (re.compile(r"(^|/)Pipfile\.lock$"), parse_pipfile_lock),
    (re.compile(r"(^|/)package\.json$"), parse_package_json),
    (re.compile(r"(^|/)package-lock\.json$"), parse_package_lock),
    (re.compile(r"(^|/)npm-shrinkwrap\.json$"), parse_package_lock),
    (re.compile(r"(^|/)go\.mod$"), parse_go_mod),
    (re.compile(r"(^|/)pom\.xml$"), parse_pom),
    (re.compile(r"(^|/)composer\.json$"), parse_composer_json),
    (re.compile(r"(^|/)composer\.lock$"), parse_composer_lock),
    (re.compile(r"(^|/)Gemfile$"), parse_gemfile),
    (re.compile(r"(^|/)Gemfile\.lock$"), parse_gemfile_lock),
    (re.compile(r"\.(cs|fs|vb)proj$|(^|/)Directory\.(Packages|Build)\.props$"), parse_msbuild),
    (re.compile(r"(^|/)packages\.config$"), parse_packages_config),
    (re.compile(r"(^|/)packages\.lock\.json$"), parse_nuget_lock),
    (re.compile(r"(^|/)build\.gradle(\.kts)?$"), parse_gradle),
    (re.compile(r"(^|/)libs\.versions\.toml$"), parse_gradle_catalog),
    (re.compile(r"(^|/)gradle\.lockfile$"), parse_gradle_lockfile),
    (re.compile(r"(^|/)Cargo\.toml$"), parse_cargo_toml),
    (re.compile(r"(^|/)Cargo\.lock$"), parse_cargo_lock),
    (re.compile(r"(^|/)pubspec\.yaml$"), parse_pubspec),
    (re.compile(r"(^|/)pubspec\.lock$"), parse_pubspec_lock),
    (re.compile(r"(^|/)Package\.swift$"), parse_package_swift),
    (re.compile(r"(^|/)Package\.resolved$"), parse_package_resolved),
    (re.compile(r"(^|/)Podfile$"), parse_podfile),
    (re.compile(r"(^|/)Podfile\.lock$"), parse_podfile_lock),
)


def _definition_root(manifest: str) -> str:
    root = posixpath.dirname(manifest)

    return posixpath.dirname(root) if posixpath.basename(root) == "gradle" else root


def _root_depth(definition: Dependency) -> int:
    root = _definition_root(definition.manifest)

    return root.count("/") + 1 if root else 0


def _applies_to(definition: Dependency, reference: Dependency) -> bool:
    root = _definition_root(definition.manifest)

    if root and not reference.manifest.startswith(root + "/"):
        return False

    if reference.alias:
        return definition.alias == reference.alias

    return definition.key() == reference.key()


def _resolve_reference(reference: Dependency, definitions: list[Dependency]) -> list[Dependency]:
    """A versionless reference takes the version from the nearest applicable definition(s)."""
    candidates = [item for item in definitions if item.ecosystem == reference.ecosystem and _applies_to(item, reference)]

    if not candidates:
        return [] if reference.alias else [reference]

    depth = max(_root_depth(item) for item in candidates)
    nearest = [item for item in candidates if _root_depth(item) == depth]

    return [
        dataclasses.replace(reference, name=item.name, version=item.version, spec=item.spec, alias="")
        for item in nearest
    ]


def _apply_definitions(found: list[Dependency]) -> list[Dependency]:
    """Attach central version definitions to the references they serve; drop unused definitions."""
    definitions = [item for item in found if item.defines]
    applied: list[Dependency] = []

    for dependency in found:
        if dependency.defines:
            continue

        if dependency.direct and not dependency.spec and not dependency.version:
            applied.extend(_resolve_reference(dependency, definitions))
        else:
            applied.append(dependency)

    return applied


def _merge(found: list[Dependency]) -> list[Dependency]:
    """
    One entry per (ecosystem, package, version).

    A declared dependency without a pin borrows the version its lockfile
    resolved, so it can be checked for advisories while still pointing at
    the manifest line. Lockfile-only packages are transitive.
    """

    found = _apply_definitions(found)
    declared = [dependency for dependency in found if dependency.direct]
    locked = [dependency for dependency in found if not dependency.direct]

    resolved: dict[tuple[str, str], set[str]] = {}

    for dependency in locked:
        if dependency.version:
            resolved.setdefault(dependency.key(), set()).add(dependency.version)

    merged: dict[tuple[str, str, str], Dependency] = {}
    _merge_declared(declared, resolved, merged)
    _merge_locked(locked, merged)

    return sorted(
        merged.values(),
        key=lambda item: (item.ecosystem, normalize_package(item.ecosystem, item.name), item.version),
    )


def _merge_declared(
    declared: list[Dependency],
    resolved: dict[tuple[str, str], set[str]],
    merged: dict[tuple[str, str, str], Dependency],
) -> None:
    for dependency in declared:
        versions = resolved.get(dependency.key(), set())
        if not dependency.version and len(versions) == 1:
            dependency.version = next(iter(versions))

        identity = (*dependency.key(), dependency.version)
        current = merged.get(identity)
        if current is None or (
            current.scope == DEVELOPMENT and dependency.scope == RUNTIME
        ):
            merged[identity] = dependency


def _merge_locked(
    locked: list[Dependency],
    merged: dict[tuple[str, str, str], Dependency],
) -> None:
    for dependency in locked:
        if not dependency.version:
            continue
        identity = (*dependency.key(), dependency.version)
        if identity not in merged:
            merged[identity] = dependency


def _validate_manifest_syntax(relative: str, text: str) -> None:
    """Reject malformed structured manifests instead of treating them as empty."""
    name = posixpath.basename(relative).lower()
    if name in {
        "package.json", "package-lock.json", "npm-shrinkwrap.json",
        "pipfile.lock", "composer.json", "composer.lock", "packages.lock.json",
        "package.resolved",
    }:
        document = json.loads(text)
        if name == "composer.json" and not isinstance(document, dict):
            raise ValueError("Composer manifest root must be an object.")
    elif name in {"pyproject.toml", "cargo.toml", "cargo.lock"}:
        tomllib.loads(text)
    elif (
        name == "pom.xml"
        or name == "packages.config"
        or name == "directory.packages.props"
        or name.endswith((".csproj", ".fsproj", ".vbproj"))
    ):
        ElementTree.fromstring(text)


def _pubspec_limitations(text: str, manifest: str) -> list[dict[str, str]]:
    unsupported = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if re.match(r"^(path|git|sdk):", line):
            unsupported.append({
                "platform": "Flutter / Dart pub",
                "path": manifest,
                "reason": f"Local, Git or SDK dependency at line {number} is not advisory-resolved.",
            })
        elif line.startswith(("hosted:", "url:")) and not re.search(
            r"pub\.dev|pub\.dartlang\.org", line
        ):
            unsupported.append({
                "platform": "Flutter / Dart pub",
                "path": manifest,
                "reason": f"Non-pub.dev hosted dependency at line {number} is not advisory-resolved.",
            })
    return unsupported


def _cargo_limitations(text: str, manifest: str) -> list[dict[str, str]]:
    unsupported = re.search(r"\b(git|path|registry-index)\s*=", text)
    private_registry = re.search(r"""\bregistry\s*=\s*["'](?!crates-io["'])""", text)
    if not unsupported and not private_registry:
        return []
    return [{
        "platform": "Rust / Cargo",
        "path": manifest,
        "reason": "Git, path and private-registry Cargo dependencies are not resolved against the public crates.io advisory source.",
    }]


def _go_replace_limitation(line: str, number: int, manifest: str) -> dict[str, str] | None:
    if not line.startswith("replace "):
        return None
    return {
        "platform": "Go modules",
        "path": manifest,
        "reason": f"Go replace directive at line {number} is not resolved by the advisory scanner.",
    }


def _go_require_limitation(
    line: str, number: int, in_require: bool, manifest: str
) -> dict[str, str] | None:
    if line == "require" or line.startswith("require "):
        parts = line[len("require"):].strip().split()
        if len(parts) < 2:
            return {
                "platform": "Go modules",
                "path": manifest,
                "reason": f"Malformed Go require directive at line {number}.",
            }
    elif in_require and line and not line.startswith("//") and len(line.split()) < 2:
        return {
            "platform": "Go modules",
            "path": manifest,
            "reason": f"Malformed Go require block entry at line {number}.",
        }
    return None


def _go_mod_limitations(text: str, manifest: str) -> list[dict[str, str]]:
    limitations = []
    in_require = False
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        limitation = _go_replace_limitation(line, number, manifest)
        limitation = limitation or _go_require_limitation(line, number, in_require, manifest)
        if limitation:
            limitations.append(limitation)
    return limitations


def _gradle_alias_references(text: str) -> set[str]:
    pattern = (
        r"\\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|"
        r"testRuntimeOnly|kapt|ksp|classpath)\\s*\\(?\\s*(libs\\.[\\w.]+)"
    )
    return set(re.findall(pattern, text))


def _gradle_catalog_aliases(root: Path, manifest: str) -> set[str]:
    parent = Path(manifest).parent
    candidates = (
        root / "gradle" / "libs.versions.toml",
        root / parent / "gradle" / "libs.versions.toml",
    )
    catalog = next((path for path in candidates if path.is_file()), None)
    if catalog is None:
        return set()
    try:
        document = tomllib.loads(_read(catalog))
    except (ValueError, tomllib.TOMLDecodeError, OSError):
        return set()
    libraries = (document.get("libraries") or {}).keys()
    bundles = (document.get("bundles") or {}).keys()
    return (
        {"libs." + re.sub(r"[-_.]", ".", name) for name in libraries}
        | {"libs.bundles." + re.sub(r"[-_.]", ".", name) for name in bundles}
    )


def _gradle_catalog_limitations(root: Path, manifest: str, text: str) -> list[dict[str, str]]:
    references = _gradle_alias_references(text)
    missing = sorted(references - _gradle_catalog_aliases(root, manifest))
    return [{
        "platform": "Java / Gradle",
        "path": manifest,
        "reason": f"Gradle version-catalog reference {alias} has no matching library or bundle definition.",
    } for alias in missing]


def _parse_manifest_file(
    root: Path, path: Path, relative: str, parser: Any
) -> tuple[list[Dependency], list[dict[str, str]]]:
    text = _read(path)
    try:
        _validate_manifest_syntax(relative, text)
    except (ValueError, tomllib.TOMLDecodeError, ElementTree.ParseError) as error:
        return [], [{
            "platform": "Dependencies",
            "path": relative,
            "reason": (
                "Manifest syntax is invalid; dependencies in this file "
                f"were not analysed ({type(error).__name__})."
            ),
        }]
    limitations = []
    filename = posixpath.basename(relative).lower()
    if filename == "gemfile":
        limitations.extend(_gemfile_limitations(text, relative))
    if filename == "pubspec.yaml":
        limitations.extend(_pubspec_limitations(text, relative))
    if filename == "cargo.toml":
        limitations.extend(_cargo_limitations(text, relative))
    if filename == "go.mod":
        limitations.extend(_go_mod_limitations(text, relative))
    if filename in {"build.gradle", "build.gradle.kts"}:
        limitations.extend(_gradle_catalog_limitations(root, relative, text))
    return parser(text, relative), limitations


def discover_dependencies_with_limitations(
    root: Path,
) -> tuple[list[Dependency], list[dict[str, str]]]:
    """Find dependencies and report malformed structured manifests explicitly."""
    root = Path(root).resolve()
    found: list[Dependency] = []
    limitations: list[dict[str, str]] = []
    for path in iter_files(root):
        relative = path.relative_to(root).as_posix()
        for pattern, parser in PARSERS:
            if pattern.search(relative):
                dependencies, gaps = _parse_manifest_file(root, path, relative, parser)
                found.extend(dependencies)
                limitations.extend(gaps)
                break
    return _merge(found), limitations


def discover_dependencies(root: Path) -> list[Dependency]:
    """Backward-compatible dependency-only discovery interface."""
    return discover_dependencies_with_limitations(root)[0]
