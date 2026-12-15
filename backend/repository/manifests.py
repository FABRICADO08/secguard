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

from backend.repository.archives import read_mpk_text_members
from backend.repository.manifest_limitations import manifest_limitations
from backend.repository.manifest_php_ruby import (
    parse_composer_json,
    parse_composer_lock,
    parse_gemfile,
    parse_gemfile_lock,
)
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
    PYPI,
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


def _excluded(relative: str, exclude_paths: tuple[str, ...]) -> bool:
    """Return whether a repository-relative path is explicitly excluded."""
    normalized = relative.strip("/").replace("\\", "/")
    return any(
        normalized == excluded or normalized.startswith(excluded + "/")
        for excluded in exclude_paths
        if excluded
    )


def _should_visit_directory(
    current_path: Path, name: str, relative_dir: str, exclude_paths: tuple[str, ...]
) -> bool:
    candidate = (Path(relative_dir) / name).as_posix()
    return (
        name not in SKIPPED_DIRECTORIES
        and not (current_path / name).is_symlink()
        and not _excluded(candidate, exclude_paths)
    )


def _directory_exclusion_reason(
    current_path: Path, name: str, relative_dir: str, exclude_paths: tuple[str, ...]
) -> str:
    candidate = (Path(relative_dir) / name).as_posix()
    directory = current_path / name
    if name in SKIPPED_DIRECTORIES:
        return "default_policy_directory"
    if directory.is_symlink():
        return "symlink_directory"
    if _excluded(candidate, exclude_paths):
        return "configured_exclusion"
    return ""


def _walkable_directories(
    current_path: Path, directories: list[str], relative_dir: str,
    exclude_paths: tuple[str, ...], coverage: dict[str, Any] | None,
) -> list[str]:
    visit = []
    for name in sorted(directories):
        reason = _directory_exclusion_reason(current_path, name, relative_dir, exclude_paths)
        if reason:
            if coverage is not None:
                path = (Path(relative_dir) / name).as_posix()
                coverage["excluded_directories"].append({"path": path, "reason": reason})
        else:
            visit.append(name)
    return visit


def _record_symlink_file(path: Path, root: Path, coverage: dict[str, Any] | None) -> bool:
    if not path.is_symlink():
        return False
    if coverage is not None:
        coverage["excluded_files"].append({
            "path": path.relative_to(root).as_posix(), "reason": "symlink_file"
        })
    return True


def iter_files(
    root: Path,
    exclude_paths: tuple[str, ...] = (),
    coverage: dict[str, Any] | None = None,
):
    """Yield repository files and optionally record every traversal policy exclusion."""
    root = Path(root).resolve()
    count = 0
    if coverage is not None:
        coverage.setdefault("excluded_directories", [])
        coverage.setdefault("excluded_files", [])
    for current, directories, filenames in os.walk(root, topdown=True, followlinks=False, onerror=_walk_error):
        current_path = Path(current)
        relative_dir = current_path.relative_to(root).as_posix()
        depth = len(current_path.relative_to(root).parts)
        directories[:] = _walkable_directories(
            current_path, directories, relative_dir, exclude_paths, coverage
        )
        if depth >= MAX_REPOSITORY_DEPTH and directories:
            raise RepositoryScanLimitError(
                f"Repository exceeds the maximum directory depth of {MAX_REPOSITORY_DEPTH}.",
            )
        for filename in sorted(filenames):
            path = current_path / filename
            if _record_symlink_file(path, root, coverage):
                continue
            count += 1
            if count > MAX_REPOSITORY_FILES:
                raise RepositoryScanLimitError(
                    f"Repository exceeds the maximum of {MAX_REPOSITORY_FILES} files.",
                )
            if coverage is not None:
                coverage["files_visited"] = count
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





def parse_mendix_dependencies_json(text: str, manifest: str) -> list[Dependency]:
    """Parse Mendix JavaScript-action dependencies.json entries."""
    try:
        document = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(document, list):
        return []
    dependencies = []
    for item in document:
        if not isinstance(item, dict):
            continue
        for name, metadata in item.items():
            if not isinstance(name, str) or not name or not isinstance(metadata, dict):
                continue
            version = str(metadata.get("version") or "").strip()
            dependencies.append(Dependency(
                name=name,
                ecosystem=NPM,
                version=version,
                spec=version,
                manifest=manifest,
                line=_line_of(text, f'"{name}"'),
                direct=not bool(metadata.get("transitive", False)),
                scope=RUNTIME,
            ))
    return dependencies


def _cyclonedx_maven_dependency(
    component: Any, manifest: str
) -> Dependency | None:
    """Convert one Maven CycloneDX component into a resolved dependency."""
    if not isinstance(component, dict):
        return None
    purl = str(component.get("purl") or "")
    group = str(component.get("group") or "")
    name = str(component.get("name") or "")
    if not (purl.startswith("pkg:maven/") and group and name):
        return None
    version = str(component.get("version") or "")
    return Dependency(
        name=f"{group}:{name}", ecosystem=MAVEN, version=version,
        spec=version, manifest=manifest, line=0, direct=False, scope=RUNTIME,
    )


def _cyclonedx_child_components(component: Any) -> list[Any]:
    """Return nested components in source order for depth-first traversal."""
    if not isinstance(component, dict):
        return []
    children = component.get("components")
    return children if isinstance(children, list) else []


def _visit_cyclonedx_components(
    components: Any, manifest: str, dependencies: list[Dependency]
) -> None:
    """Collect Maven components from a nested CycloneDX component tree."""
    pending = list(reversed(components)) if isinstance(components, list) else []
    while pending:
        component = pending.pop()
        dependency = _cyclonedx_maven_dependency(component, manifest)
        if dependency is not None:
            dependencies.append(dependency)
        pending.extend(reversed(_cyclonedx_child_components(component)))


def parse_cyclonedx_sbom(text: str, manifest: str) -> list[Dependency]:
    """Import Maven components from a CycloneDX SBOM as resolved dependencies."""
    try:
        document = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        return []
    dependencies: list[Dependency] = []
    _visit_cyclonedx_components(document.get("components"), manifest, dependencies)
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


PARSERS = (
    (re.compile(r"(^|/)requirements[^/]*\.(txt|in)$"), parse_requirements),
    (re.compile(r"(^|/)pyproject\.toml$"), parse_pyproject),
    (re.compile(r"(^|/)poetry\.lock$"), parse_poetry_lock),
    (re.compile(r"(^|/)Pipfile\.lock$"), parse_pipfile_lock),
    (re.compile(r"(^|/)package\.json$"), parse_package_json),
    (re.compile(r"(^|/)package-lock\.json$"), parse_package_lock),
    (re.compile(r"(^|/)dependencies\.json$"), parse_mendix_dependencies_json),
    (re.compile(r"(^|/)(?:vendorlib-sbom|sbom|bom|cyclonedx)\.json$|\.cdx\.json$"), parse_cyclonedx_sbom),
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
        if len(versions) == 1:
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


def _validate_json_manifest(name: str, text: str) -> None:
    document = json.loads(text)
    if name == "composer.json" and not isinstance(document, dict):
        raise ValueError("Composer manifest root must be an object.")
    if name == "dependencies.json" and not isinstance(document, list):
        raise ValueError("Mendix dependencies manifest root must be an array.")
    if name in {"vendorlib-sbom.json", "sbom.json", "bom.json", "cyclonedx.json"}:
        if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
            raise ValueError("SBOM must be a CycloneDX document.")
        if not isinstance(document.get("components"), list):
            raise ValueError("CycloneDX components must be an array.")


def _validate_manifest_syntax(relative: str, text: str) -> None:
    """Reject malformed structured manifests instead of treating them as empty."""
    name = posixpath.basename(relative).lower()
    json_names = {
        "package.json", "package-lock.json", "npm-shrinkwrap.json",
        "pipfile.lock", "composer.json", "composer.lock", "packages.lock.json",
        "package.resolved", "dependencies.json", "vendorlib-sbom.json",
        "sbom.json", "bom.json", "cyclonedx.json",
    }
    toml_names = {"pyproject.toml", "cargo.toml", "cargo.lock", "libs.versions.toml"}
    xml_names = (
        "pom.xml", "packages.config", "directory.packages.props",
    )
    if name in json_names:
        _validate_json_manifest(name, text)
    elif name in toml_names:
        tomllib.loads(text)
    elif name in xml_names or name.endswith((".csproj", ".fsproj", ".vbproj")):
        ElementTree.fromstring(text)


def _collect_unsupported_cyclonedx(
    components: Any, unsupported: set[str]
) -> None:
    if not isinstance(components, list):
        return
    for component in components:
        if not isinstance(component, dict):
            continue
        purl = str(component.get("purl") or "")
        if purl.startswith("pkg:"):
            ecosystem = purl[4:].split("/", 1)[0].split("@", 1)[0].lower()
            if ecosystem != "maven":
                unsupported.add(ecosystem)
        elif component.get("type") == "library":
            unsupported.add("component-without-package-url")
        _collect_unsupported_cyclonedx(component.get("components"), unsupported)


def _cyclonedx_unsupported_components(text: str, relative: str) -> list[dict[str, str]]:
    if not re.search(r"(?:vendorlib-sbom|sbom|bom|cyclonedx)\.json$|\.cdx\.json$", relative, re.IGNORECASE):
        return []
    try:
        document = json.loads(text)
    except (ValueError, TypeError):
        return []
    unsupported: set[str] = set()
    components = document.get("components") if isinstance(document, dict) else None
    _collect_unsupported_cyclonedx(components, unsupported)
    if not unsupported:
        return []
    ecosystems = ", ".join(sorted(unsupported))
    return [{
        "platform": "Dependencies",
        "path": relative,
        "reason": (
            "CycloneDX SBOM contains components from ecosystems not imported by this "
            f"scanner version ({ecosystems}); vulnerability coverage for those components is incomplete."
        ),
    }]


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
    return (
        parser(text, relative),
        manifest_limitations(root, relative, text)
        + _cyclonedx_unsupported_components(text, relative),
    )


def _mpk_manifest_dependencies(member) -> tuple[list[Dependency], list[dict[str, str]]]:
    for pattern, parser in PARSERS:
        if not pattern.search(member.path):
            continue
        try:
            _validate_manifest_syntax(member.path, member.content)
        except (ValueError, tomllib.TOMLDecodeError, ElementTree.ParseError) as error:
            return [], [{
                "platform": "Dependencies", "path": member.path,
                "reason": f"MPK dependency manifest syntax is invalid ({type(error).__name__}).",
            }]
        return (
            parser(member.content, member.path),
            _cyclonedx_unsupported_components(member.content, member.path),
        )

    member_name = member.path.rsplit("/", 1)[-1].casefold()
    unsupported = {
        name.casefold(): ecosystem
        for name, ecosystem in UNSUPPORTED_MANIFESTS.items()
    }
    ecosystem = unsupported.get(member_name)
    if ecosystem:
        return [], [{
            "platform": "Dependencies",
            "path": member.path,
            "reason": (
                f"MPK dependency manifest uses an unsupported package manager "
                f"({ecosystem}); dependencies in this manifest were not analysed."
            ),
        }]
    return [], []


def _mpk_dependency_discovery(path: Path, relative: str):
    members, coverage = read_mpk_text_members(path, relative)
    dependencies: list[Dependency] = []
    limitations: list[dict[str, str]] = []
    if coverage["files_skipped"] or coverage["errors"]:
        unsupported = {
            name.casefold(): ecosystem
            for name, ecosystem in UNSUPPORTED_MANIFESTS.items()
        }
        details = list(coverage["errors"][:2])
        for skipped in coverage["skipped_members"]:
            member_name = skipped.rsplit("/", 1)[-1].casefold()
            ecosystem = unsupported.get(member_name)
            if ecosystem:
                details.append(
                    f"unsupported package-manager manifest {skipped} ({ecosystem})"
                )
        if not details:
            details = ["one or more archive members were skipped."]
        limitations.append({
            "platform": "Dependencies", "path": relative,
            "reason": "MPK archive dependency coverage is partial: " + "; ".join(details),
        })
    for member in members:
        found, gaps = _mpk_manifest_dependencies(member)
        dependencies.extend(found)
        limitations.extend(gaps)
    return dependencies, limitations


def _manifest_dependencies(root: Path, path: Path, relative: str):
    for pattern, parser in PARSERS:
        if pattern.search(relative):
            return _parse_manifest_file(root, path, relative, parser)
    return [], []


def discover_dependencies_with_limitations(
    root: Path, exclude_paths: tuple[str, ...] = ()
) -> tuple[list[Dependency], list[dict[str, str]]]:
    """Find dependencies and report malformed structured manifests explicitly."""
    root = Path(root).resolve()
    found: list[Dependency] = []
    limitations: list[dict[str, str]] = []
    for path in iter_files(root, exclude_paths=exclude_paths):
        relative = path.relative_to(root).as_posix()
        if path.suffix.lower() == ".mpk":
            dependencies, gaps = _mpk_dependency_discovery(path, relative)
        else:
            dependencies, gaps = _manifest_dependencies(root, path, relative)
        found.extend(dependencies)
        limitations.extend(gaps)
    return _merge(found), limitations


def discover_dependencies(root: Path) -> list[Dependency]:
    """Backward-compatible dependency-only discovery interface."""
    return discover_dependencies_with_limitations(root)[0]
