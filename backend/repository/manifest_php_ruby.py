"""PHP Composer and Ruby Bundler manifest parsers."""

from __future__ import annotations

import json
import re

from backend.repository.dependency import DEVELOPMENT, RUNTIME, Dependency
from backend.repository.dependency import line_of as _line_of
from backend.repository.versions import PACKAGIST, RUBYGEMS, is_exact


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
