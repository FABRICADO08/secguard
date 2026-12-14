"""Postgres-backed storage, selected when ``DATABASE_URL`` is configured.

The rest of the application keeps calling the same functions in
``backend.storage.scans``, ``backend.storage.findings`` and
``backend.storage.application_names``; those modules dispatch here when a
connection string is present and fall back to the JSON-file store otherwise.

Rows are stored as JSONB so the document shape stays identical to the
file-based store and no per-field migration is needed when the payload grows.

The driver is pg8000 (pure Python, BSD-licensed), which takes connection
parameters rather than a URL, so the configured URL is parsed here. Neon
connection strings carry ``sslmode=require``; that maps to a default TLS
context.
"""

from __future__ import annotations

import json
import ssl
import threading
import time
from collections.abc import Callable
from contextlib import contextmanager
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from backend.config import settings
from backend.security.url_redaction import redact_sensitive_urls

_lock = threading.Lock()

# Schemas (setup functions) already created in this process.
_ready: set = set()

# Held while a schema is created, so concurrent first callers wait for the tables.
_setup_lock = threading.RLock()

# Tests override selection/connection through these two hooks.
_override = None

_connector = None


def use_database() -> bool:
    if _override is not None:
        return _override

    return bool(settings.DATABASE_URL)


def _connection_kwargs(url: str) -> dict[str, Any]:
    parts = urlsplit(url)

    query = dict(parse_qsl(parts.query))

    kwargs: dict[str, Any] = {
        "user": unquote(parts.username or ""),
        "password": unquote(parts.password or ""),
        "host": parts.hostname or "localhost",
        "port": parts.port or 5432,
        "database": parts.path.lstrip("/") or None,
    }

    sslmode = query.get("sslmode", "")

    if sslmode and sslmode != "disable":
        kwargs["ssl_context"] = ssl.create_default_context()

    return kwargs


def _connect():
    if _connector is not None:
        return _connector()

    import pg8000

    return pg8000.connect(**_connection_kwargs(settings.DATABASE_URL))


def ping() -> None:
    """Run a trivial query; raises when the database cannot be reached."""
    connection = _connect()
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT 1")
        cursor.fetchone()
    finally:
        connection.close()


def _schema_ready(schema) -> bool:
    """The schema is created once per process per table group."""

    with _lock:
        return schema in _ready


def _run_setup(setup, connection) -> None:
    with _setup_lock:
        if _schema_ready(setup):
            return

        setup(connection)
        connection.commit()

        with _lock:
            _ready.add(setup)


@contextmanager
def _connection(init=None):
    """Open a connection, first running the caller's schema setup once.

    ``init`` defaults to the core schema; modules with their own tables
    pass a setup function so their schema exists without forcing the core
    one. Concurrent first callers wait for the setup; a failed setup is
    not marked done, so the next call retries.
    """

    setup = init or init_schema

    connection = _connect()

    try:
        if not _schema_ready(setup):
            _run_setup(setup, connection)
    except BaseException:
        connection.close()
        raise

    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


TABLES = (
    """
            CREATE TABLE IF NOT EXISTS applications (
                id TEXT PRIMARY KEY,
                data JSONB NOT NULL
            )
    """,
    """
            CREATE TABLE IF NOT EXISTS findings (
                application_id TEXT PRIMARY KEY,
                data JSONB NOT NULL
            )
    """,
    """
            CREATE TABLE IF NOT EXISTS application_names (
                repository TEXT PRIMARY KEY,
                name TEXT NOT NULL
            )
    """,
    """
            CREATE TABLE IF NOT EXISTS finding_triage (
                system TEXT NOT NULL,
                finding TEXT NOT NULL,
                data JSONB NOT NULL,
                PRIMARY KEY (system, finding)
            )
    """,
)


def init_schema(connection=None) -> None:
    """Create the core tables; safe to call on every request.

    Takes an open connection when called from ``_connection``; called
    directly (as tests do) it opens and closes its own.
    """

    if connection is None:
        if _schema_ready(init_schema):
            return

        owned = _connect()

        try:
            _run_setup(init_schema, owned)
        finally:
            owned.close()

        return

    with connection.cursor() as cursor:
        _migrate(cursor)


# Append a version for every schema change; never edit an applied one.
MIGRATIONS: dict[int, tuple[str, ...]] = {1: TABLES}

SCHEMA_VERSION = max(MIGRATIONS)

_MIGRATION_LOCK = 0x5EC6A4D


class SchemaTooNew(RuntimeError):
    """The database was migrated by a newer SecGuard release than this one."""


def _migrate(cursor) -> None:
    cursor.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at DOUBLE PRECISION NOT NULL)"
    )
    # Held until commit, so workers and instances starting together migrate one at a time.
    cursor.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK,))
    cursor.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
    current = int(cursor.fetchone()[0])

    if current > SCHEMA_VERSION:
        raise SchemaTooNew(f"Database schema version {current} is newer than this release ({SCHEMA_VERSION}).")

    for version in sorted(version for version in MIGRATIONS if version > current):
        for statement in MIGRATIONS[version]:
            cursor.execute(statement)
        cursor.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (%s, %s)", (version, time.time()))


def reset() -> None:
    """Drop the cached schema flags and test hooks (used by tests)."""

    global _override, _connector

    _ready.clear()
    _override = None
    _connector = None


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value

    return json.loads(value)


# ------------------------------------------------------------- applications


def save_application(application: dict[str, Any]) -> None:
    application = redact_sensitive_urls(application)
    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO applications (id, data)
                VALUES (%s, %s)
                ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data
                """,
                (application["id"], application),
            )


def load_application(application_id: str) -> dict[str, Any]:
    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT data FROM applications WHERE id = %s",
                (application_id,),
            )
            row = cursor.fetchone()

    if row is None:
        raise FileNotFoundError(
            f"Stored application does not exist: {application_id}"
        )

    return _as_dict(row[0])


def application_exists(application_id: str) -> bool:
    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT 1 FROM applications WHERE id = %s",
                (application_id,),
            )
            row = cursor.fetchone()

    return row is not None


def delete_application(application_id: str) -> bool:
    if not application_id or "/" in application_id or "\\" in application_id:
        return False

    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM findings WHERE application_id = %s",
                (application_id,),
            )
            cursor.execute(
                "DELETE FROM applications WHERE id = %s",
                (application_id,),
            )
            return cursor.rowcount > 0


def _component_exposure_summary(repository: dict[str, Any]) -> dict[str, Any]:
    dependencies = repository.get("dependencies")
    vulnerabilities = repository.get("vulnerabilities")
    affected = _affected_component_count(vulnerabilities)
    return {
        "available": isinstance(dependencies, list),
        "components": len(dependencies) if isinstance(dependencies, list) else None,
        "vulnerabilities": len(vulnerabilities) if isinstance(vulnerabilities, list) else None,
        "affected_components": affected if isinstance(vulnerabilities, list) else None,
    }


def _affected_component_count(vulnerabilities: Any) -> int:
    if not isinstance(vulnerabilities, list):
        return 0
    affected = set()
    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue
        package = item.get("package") or item.get("name")
        if package:
            affected.add((str(item.get("ecosystem") or "").lower(), str(package).lower()))
    return len(affected)


def _application_security_summary(security: dict[str, Any]) -> dict[str, Any]:
    return {
        "risk_score": security.get("risk_score", 0),
        "risk_grade": security.get("risk_grade", ""),
        "total_findings": security.get("total_findings", len(security.get("findings", []))),
        "severity_counts": security.get("severity_counts", {}),
    }


def _application_repository_summary(data: dict[str, Any], repository: dict[str, Any]) -> dict[str, Any]:
    return {
        "repository": (repository.get("repository") or {}).get("name", ""),
        "scan_id": repository.get("scan_id") or data.get("id"),
        "scan_history": repository.get("scan_history") or [],
        "health": repository.get("health") or {},
        "maintainability": (repository.get("maintainability") or {}).get("rating"),
        "scan": repository.get("scan") or {},
        "component_exposure": _component_exposure_summary(repository),
    }


def application_summary(data: dict[str, Any]) -> dict[str, Any]:
    """Build the public portfolio summary for one stored application."""
    data = redact_sensitive_urls(data)
    security = data.get("security") or {}
    repository = data.get("repository") or {}
    return {
        "id": data.get("id"),
        "name": data.get("name"),
        "url": data.get("final_url"),
        "requested_url": data.get("requested_url"),
        "target_url": data.get("target_url") or data.get("requested_url") or data.get("final_url"),
        "platform": data.get("platform", "Unknown"),
        "status": data.get("status", "unknown"),
        "created_at": data.get("created_at"),
        "updated_at": data.get("updated_at"),
        **_application_security_summary(security),
        **_application_repository_summary(data, repository),
    }


def list_applications() -> list[dict[str, Any]]:
    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT data FROM applications")
            rows = cursor.fetchall()

    applications = []

    for (raw,) in rows:
        try:
            data = _as_dict(raw)
        except (ValueError, TypeError):
            continue

        safe = redact_sensitive_urls(data)
        if safe != data:
            save_application(safe)
        applications.append(application_summary(safe))

    applications.sort(
        key=lambda item: item.get("updated_at") or "",
        reverse=True,
    )

    return applications


# ----------------------------------------------------------------- findings


def save_findings(application_id: str, findings: list[dict[str, Any]]) -> None:
    findings = redact_sensitive_urls(findings)
    payload = {"application_id": application_id, "findings": findings}

    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO findings (application_id, data)
                VALUES (%s, %s)
                ON CONFLICT (application_id) DO UPDATE SET data = EXCLUDED.data
                """,
                (application_id, payload),
            )


def load_findings(application_id: str) -> list[dict[str, Any]]:
    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT data FROM findings WHERE application_id = %s",
                (application_id,),
            )
            row = cursor.fetchone()

    if row is None:
        return []

    data = _as_dict(row[0])
    safe = redact_sensitive_urls(data)
    if safe != data:
        with _connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE findings SET data = %s WHERE application_id = %s",
                    (safe, application_id),
                )
    return safe.get("findings", [])


def load_findings_many(application_ids: list[str]) -> dict[str, list[dict[str, Any]]]:
    """Load scan findings for a portfolio in one database round trip."""
    identifiers = list(dict.fromkeys(str(item) for item in application_ids if item))
    if not identifiers:
        return {}
    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT application_id, data FROM findings WHERE application_id = ANY(%s)",
                (identifiers,),
            )
            rows = cursor.fetchall()
    result = {}
    for application_id, raw in rows:
        data = _as_dict(raw)
        safe = redact_sensitive_urls(data)
        if safe != data:
            with _connection() as connection, connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE findings SET data = %s WHERE application_id = %s",
                    (safe, application_id),
                )
        result[str(application_id)] = safe.get("findings", [])
    return result


# ---------------------------------------------------------- application names


def all_names() -> dict[str, str]:
    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT repository, name FROM application_names")
            rows = cursor.fetchall()

    return {str(repository): str(name) for repository, name in rows}


def set_name(repository: str, name: str) -> None:
    with _connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO application_names (repository, name)
                VALUES (%s, %s)
                ON CONFLICT (repository) DO UPDATE SET name = EXCLUDED.name
                """,
                (repository.lower(), name),
            )


# ------------------------------------------------------------- finding triage


def load_triage(system: str) -> dict[str, dict[str, Any]]:
    with _connection() as connection, connection.cursor() as cursor:
        cursor.execute("SELECT finding, data FROM finding_triage WHERE system = %s", (system,))
        rows = cursor.fetchall()

    return {str(finding): _as_dict(data) for finding, data in rows}


def update_triage(
    system: str,
    finding: str,
    change: Callable[[dict[str, Any]], tuple[dict[str, Any] | None, str]],
) -> tuple[dict[str, Any] | None, str]:
    """Read, change and write one record while holding a per-finding transaction lock."""
    with _connection() as connection, connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"{system}\n{finding}",))
        cursor.execute(
            "SELECT data FROM finding_triage WHERE system = %s AND finding = %s",
            (system, finding),
        )
        row = cursor.fetchone()
        record, problem = change(_as_dict(row[0]) if row else {})
        if record is not None:
            cursor.execute(
                """
                INSERT INTO finding_triage (system, finding, data)
                VALUES (%s, %s, %s)
                ON CONFLICT (system, finding) DO UPDATE SET data = EXCLUDED.data
                """,
                (system, finding, record),
            )
    return record, problem


def delete_triage_system(system: str) -> int:
    """Delete all workflow decisions for a system in one transaction."""
    with _connection() as connection, connection.cursor() as cursor:
        cursor.execute("DELETE FROM finding_triage WHERE system = %s", (system,))
        return cursor.rowcount


def remove_name(repository: str) -> bool:
    """Delete a repository display-name override."""
    with _connection() as connection, connection.cursor() as cursor:
        cursor.execute("DELETE FROM application_names WHERE repository = %s", (repository.lower(),))
        return cursor.rowcount > 0
