"""Persistence for portfolio and system objective records."""

from __future__ import annotations

from typing import Any

from backend.storage import portfolio_settings

_KEY = "objective_records"


def load() -> list[dict[str, Any]]:
    records = portfolio_settings.load(_KEY).get("records")
    return [record for record in records if isinstance(record, dict)] if isinstance(records, list) else []


def save(records: list[dict[str, Any]]) -> None:
    portfolio_settings.save(_KEY, {"records": records})
