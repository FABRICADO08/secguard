"""Version parsing and comparison per package ecosystem."""

from __future__ import annotations

import re
from typing import Any

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

PYPI = "PyPI"
NPM = "npm"
GO = "Go"
MAVEN = "Maven"
PACKAGIST = "Packagist"
RUBYGEMS = "RubyGems"
NUGET = "NuGet"
CARGO = "crates.io"
PUB = "Pub"
SWIFT = "SwiftURL"
COCOAPODS = "CocoaPods"

ECOSYSTEMS = (PYPI, NPM, GO, MAVEN, PACKAGIST, RUBYGEMS, NUGET, CARGO, PUB, SWIFT, COCOAPODS)

_SEMVER = re.compile(
    r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:[-.]?([0-9A-Za-z.-]+?))?(?:\+[0-9A-Za-z.-]+)?$"
)

EXACT = re.compile(r"^v?\d+(?:\.\d+)*(?:[-.+]?[0-9A-Za-z.-]+)?$")


def _semver_key(value: str) -> tuple[Any, ...]:
    match = _SEMVER.match(value.strip())

    if match is None:
        return ((0, 0, 0, 0), 0, ())

    numbers = tuple(int(part or 0) for part in match.groups()[:4])

    prerelease = match.group(5)

    if not prerelease:
        return (numbers, 1, ())

    # A release sorts after any of its pre-releases; within pre-releases
    # numeric identifiers compare numerically and sort before text.
    identifiers = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part)
        for part in re.split(r"[.-]", prerelease)
        if part
    )

    return (numbers, 0, identifiers)


def _maven_version(value: str) -> Version:
    """Normalize common Maven qualifiers into PEP 440's ordered release model."""
    normalized = value.strip().lower()
    normalized = re.sub(r"[.-](?:final|release|ga)$", "", normalized)
    normalized = re.sub(r"[.-]snapshot$", ".dev0", normalized)
    normalized = re.sub(r"[.-]rc[.-]?(\d+)", r"rc\1", normalized)
    normalized = re.sub(r"[.-]m[.-]?(\d+)", r"a\1", normalized)
    normalized = re.sub(r"[.-]alpha[.-]?(\d+)", r"a\1", normalized)
    normalized = re.sub(r"[.-]beta[.-]?(\d+)", r"b\1", normalized)
    return Version(normalized)


def version_key(ecosystem: str, value: str) -> tuple[Any, ...]:
    if ecosystem in (PYPI, MAVEN):
        try:
            version = Version(value) if ecosystem == PYPI else _maven_version(value)
            return (version,)
        except InvalidVersion:
            return (Version("0"),)

    return _semver_key(value)


def compare(ecosystem: str, left: str, right: str) -> int:
    a = version_key(ecosystem, left)
    b = version_key(ecosystem, right)

    return (a > b) - (a < b)


def is_prerelease(ecosystem: str, value: str) -> bool:
    if ecosystem in (PYPI, MAVEN):
        try:
            return version_key(ecosystem, value)[0].is_prerelease
        except (InvalidVersion, IndexError):
            return False

    return _semver_key(value)[1] == 0


def release_parts(ecosystem: str, value: str) -> tuple[int, int, int]:
    """Major, minor and patch numbers, zero where absent."""

    if ecosystem in (PYPI, MAVEN):
        try:
            release = version_key(ecosystem, value)[0].release + (0, 0, 0)
            return (release[0], release[1], release[2])
        except (InvalidVersion, IndexError):
            return (0, 0, 0)

    numbers = _semver_key(value)[0]

    return (numbers[0], numbers[1], numbers[2])


def is_breaking_upgrade(ecosystem: str, current: str, target: str) -> bool:
    """
    Whether moving from ``current`` to ``target`` crosses a compatibility
    boundary under semantic versioning: the major number, or the minor
    number while the major is still 0.
    """

    old = release_parts(ecosystem, current)
    new = release_parts(ecosystem, target)

    if old[0] != new[0]:
        return True

    return old[0] == 0 and old[1] != new[1]


def is_exact(value: str) -> bool:
    return bool(value) and EXACT.match(value.strip()) is not None


def _npm_range_match(spec: str, version: str) -> bool:
    spec = spec.strip()

    if spec in ("", "*", "latest", "x"):
        return True

    for alternative in spec.split("||"):
        if all(_npm_comparator(part, version) for part in alternative.split()):
            return True

    return False


def _npm_caret_matches(base: tuple[int, int, int], wildcard: list[bool], current: tuple[int, int, int]) -> bool:
    if base[0] > 0 or wildcard[1]:
        return current[0] == base[0] and current >= base
    if base[1] > 0 or wildcard[2]:
        return current[:2] == base[:2] and current >= base
    return current == base


def _npm_tilde_or_wildcard_matches(
    base: tuple[int, int, int],
    wildcard: list[bool],
    current: tuple[int, int, int],
) -> bool:
    if wildcard[1]:
        return current[0] == base[0]
    return current[:2] == base[:2] and current >= base


def _npm_comparator_base(
    numbers: list[str | None],
) -> tuple[tuple[int, int, int], list[bool]]:
    wildcard = [value is None or not value.isdigit() for value in numbers]
    base = tuple(0 if wild else int(value) for value, wild in zip(numbers, wildcard))
    return base, wildcard


def _npm_comparator(part: str, version: str) -> bool:
    match = re.match(r"^(\^|~|>=|<=|>|<|=)?v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?", part)

    if match is None:
        return False

    operator = match.group(1) or "="
    base, wildcard = _npm_comparator_base([match.group(index) for index in (2, 3, 4)])
    current = release_parts(NPM, version)

    if operator == "^":
        return _npm_caret_matches(base, wildcard, current)

    if operator == "~" or (operator == "=" and any(wildcard)):
        return _npm_tilde_or_wildcard_matches(base, wildcard, current)

    return {
        "=": current == base,
        ">=": current >= base,
        "<=": current <= base,
        ">": current > base,
        "<": current < base,
    }[operator]


def _maven_intervals(spec: str) -> list[str]:
    return re.split(r"(?<=[\]\)])\s*,\s*(?=[\[(])", spec)


def _maven_exact_match(opening: str, lower: str, closing: str, version: str) -> bool:
    return opening == "[" and closing == "]" and compare(MAVEN, version, lower.strip()) == 0


def _maven_lower_matches(opening: str, lower: str, version: str) -> bool:
    if not lower.strip():
        return True
    order = compare(MAVEN, version, lower.strip())
    return order > 0 or (opening == "[" and order == 0)


def _maven_upper_matches(closing: str, upper: str, version: str) -> bool:
    if not upper.strip():
        return True
    order = compare(MAVEN, version, upper.strip())
    return order < 0 or (closing == "]" and order == 0)


def _maven_interval_bounds(
    opening: str,
    lower: str,
    upper: str | None,
    closing: str,
    version: str,
) -> bool:
    if upper is None:
        return _maven_exact_match(opening, lower, closing, version)
    return _maven_lower_matches(opening, lower, version) and _maven_upper_matches(
        closing, upper, version
    )

def _maven_interval_matches(interval: str, version: str) -> bool:
    pattern = r"([\[(])\s*([^,\])]*?)\s*(?:,\s*([^\])]*?)\s*)?([\])])"
    match = re.fullmatch(pattern, interval)
    return bool(match and _maven_interval_bounds(*match.groups(), version))


def _maven_range_match(spec: str, version: str) -> bool:
    """Maven exact versions, intervals and unions of intervals."""
    value = spec.strip()
    if not value.startswith(("[", "(")):
        return compare(MAVEN, version, value) == 0
    return any(_maven_interval_matches(item, version) for item in _maven_intervals(value))

def _cargo_range_match(spec: str, version: str) -> bool:
    """Cargo requirements: comma-separated comparators, a bare version meaning ``^``."""
    parts = [part.strip() for part in spec.split(",") if part.strip()]

    return all(part == "*" or _npm_comparator(part if part[0] in "^~=<>" else f"^{part}", version) for part in parts)


def _pub_range_match(spec: str, version: str) -> bool:
    return spec == "any" or _npm_range_match(spec, version)


def _nuget_bound(value: str, version: str, lower: bool, inclusive: bool) -> bool:
    if not value.strip():
        return True

    order = compare(NUGET, version, value.strip())

    if order == 0:
        return inclusive

    return order > 0 if lower else order < 0


def _nuget_range_match(spec: str, version: str) -> bool:
    """NuGet ranges: a bare version is a minimum, ``[a,b)`` an interval, ``1.*`` a float."""
    interval = re.fullmatch(r"([\[(])([^,\])]*)(?:,([^\])]*))?([\])])", spec)

    if interval is None:
        if "*" in spec:
            return _npm_comparator(spec.replace("*", "x"), version)
        return bool(spec) and compare(NUGET, version, spec) >= 0

    opening, low, high, closing = interval.groups()

    if high is None:
        return opening == "[" and closing == "]" and compare(NUGET, version, low.strip()) == 0

    return _nuget_bound(low, version, True, opening == "[") and _nuget_bound(high, version, False, closing == "]")


_RANGE_MATCHERS = {
    NPM: _npm_range_match,
    MAVEN: _maven_range_match,
    CARGO: _cargo_range_match,
    PUB: _pub_range_match,
    NUGET: _nuget_range_match,
}


def satisfies(ecosystem: str, spec: str, version: str) -> bool:
    """Whether ``version`` is allowed by a manifest range."""

    if ecosystem == PYPI:
        try:
            return SpecifierSet(spec.replace(" ", "")).contains(version, prereleases=False)
        except (InvalidSpecifier, InvalidVersion):
            return False

    if ecosystem in _RANGE_MATCHERS:
        return not is_prerelease(ecosystem, version) and _RANGE_MATCHERS[ecosystem](spec.strip(), version)

    return False


def newest_satisfying(ecosystem: str, spec: str, versions: list[str]) -> str:
    """The release a fresh install would pick for this range."""

    best = ""

    for version in versions:
        if satisfies(ecosystem, spec, version) and (not best or compare(ecosystem, version, best) > 0):
            best = version

    return best
