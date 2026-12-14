from __future__ import annotations


class EmptyModelError(ValueError):
    """An upload parsed as JSON but contains no platform model elements."""


class UnsupportedModelVersionError(ValueError):
    """An uploaded platform model declares an unsupported export version."""
