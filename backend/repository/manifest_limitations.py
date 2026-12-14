"""Coverage-gap reporting for partially supported dependency manifests."""

from __future__ import annotations

import json
import re
from pathlib import Path

try:
    import tomllib
except ImportError:
    import tomli as tomllib

_GEM_DECLARATION = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""")
MAX_CATALOG_BYTES = 10 * 1024 * 1024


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


def _pubspec_limitations(text: str, manifest: str) -> list[dict[str, str]]:
    unsupported = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line and not line.startswith("-"):
            unsupported.append({
                "platform": "Flutter / Dart pub",
                "path": manifest,
                "reason": f"Malformed or unsupported pubspec declaration at line {number}.",
            })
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
        r"\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|"
        r"testRuntimeOnly|kapt|ksp|classpath)\s*\(?\s*(libs\.[\w.]+)"
    )
    return set(re.findall(pattern, text))


def _gradle_catalog_aliases(root: Path, manifest: str) -> set[str]:
    parent = Path(manifest).parent
    candidates = (
        root / "gradle" / "libs.versions.toml",
        root / parent / "gradle" / "libs.versions.toml",
    )
    catalog = next((path for path in candidates if path.is_file()), None)
    if catalog is None or catalog.stat().st_size > MAX_CATALOG_BYTES:
        return set()
    try:
        document = tomllib.loads(catalog.read_text(encoding="utf-8"))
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


def _composer_limitations(text: str, manifest: str) -> list[dict[str, str]]:
    try:
        repositories = json.loads(text).get("repositories") or []
    except (json.JSONDecodeError, AttributeError):
        return []
    unsupported = [
        item for item in repositories
        if isinstance(item, dict) and item.get("type") in {"path", "vcs", "package"}
    ]
    return [{
        "platform": "PHP / Composer",
        "path": manifest,
        "reason": "Composer path, VCS or inline package repository dependencies are not resolved against Packagist.",
    }] if unsupported else []


def _maven_limitations(text: str, manifest: str) -> list[dict[str, str]]:
    limitations = []
    if re.search(r"<dependencies\b", text):
        limitations.append({
            "platform": "Java / Maven",
            "path": manifest,
            "reason": "Maven POM parsing covers declared direct dependencies only; the transitive dependency graph is not resolved.",
        })
    if re.search(r"<parent\b|<dependencyManagement\b|<scope>\s*import\s*</scope>", text):
        limitations.append({
            "platform": "Java / Maven",
            "path": manifest,
            "reason": "Maven parent and imported BOM dependency management are not evaluated; inherited or managed dependencies may be missing.",
        })
    return limitations


def _swift_limitations(text: str, manifest: str) -> list[dict[str, str]]:
    declarations = len(re.findall(r"\.package\s*\(", text))
    parsed = len(re.findall(
        r'\.package\(\s*(?:name:\s*"[^"]*"\s*,\s*)?url:\s*"([^"]+)"\s*,\s*(?:([.\w]+)\s*[:(]\s*)?(?:from:\s*)?"([^"]+)"',
        text,
    ))
    if declarations <= parsed:
        return []
    return [{
        "platform": "Swift Package Manager",
        "path": manifest,
        "reason": "One or more Package.swift package declarations use syntax the static parser cannot resolve.",
    }]


def _podfile_limitations(text: str, manifest: str) -> list[dict[str, str]]:
    unsupported = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line.startswith("pod "):
            continue
        malformed = not re.match(r"""pod\s+['"][^'"]+['"]""", line)
        non_registry = re.search(r":(?:git|path|podspec|branch|tag|commit)\s*=>", line)
        if malformed or non_registry:
            unsupported.append({
                "platform": "CocoaPods",
                "path": manifest,
                "reason": f"Malformed or non-registry pod declaration at line {number} is not resolved against the public CocoaPods registry.",
            })
    return unsupported


def manifest_limitations(root: Path, manifest: str, text: str) -> list[dict[str, str]]:
    """Return known unsupported-declaration gaps for a parsed manifest."""
    filename = Path(manifest).name.lower()
    if filename == "gemfile":
        return _gemfile_limitations(text, manifest)
    if filename == "pubspec.yaml":
        return _pubspec_limitations(text, manifest)
    if filename == "composer.json":
        return _composer_limitations(text, manifest)
    if filename == "pom.xml":
        return _maven_limitations(text, manifest)
    if filename == "package.swift":
        return _swift_limitations(text, manifest)
    if filename == "podfile":
        return _podfile_limitations(text, manifest)
    if filename == "cargo.toml":
        return _cargo_limitations(text, manifest)
    if filename == "go.mod":
        return _go_mod_limitations(text, manifest)
    if filename in {"build.gradle", "build.gradle.kts"}:
        return _gradle_catalog_limitations(root, manifest, text)
    return []
