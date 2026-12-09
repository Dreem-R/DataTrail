"""Shared fixtures for platform tests that need PostgreSQL.

Set DATATRAIL_TEST_DSN to run them (CI does, against a postgres:16 service).
Each test gets its own empty schema, so tests never see each other's rows.
"""

import os
from urllib.parse import quote
from uuid import uuid4

import pytest


@pytest.fixture
def pg_url():
    """A connection URL whose search_path is a fresh, empty schema; dropped afterwards."""
    dsn = os.environ.get("DATATRAIL_TEST_DSN")
    if not dsn:
        pytest.skip("needs a PostgreSQL (DATATRAIL_TEST_DSN)")
    psycopg = pytest.importorskip("psycopg")

    schema = f"test_{uuid4().hex[:12]}"
    sep = "&" if "?" in dsn else "?"
    url = f"{dsn}{sep}options={quote(f'-csearch_path={schema}')}"
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")
    with psycopg.connect(url, autocommit=True) as probe:
        if probe.execute("SHOW search_path").fetchone()[0] != schema:
            # A server that ignores startup options (PGlite, used for local runs
            # without Docker) shares one schema: start each test from empty tables.
            probe.execute(_DROP_PLATFORM_TABLES)
    yield url
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"DROP SCHEMA {schema} CASCADE")


_DROP_PLATFORM_TABLES = (
    "DROP TABLE IF EXISTS edges, nodes, findings, scans, schema_migrations CASCADE"
)


@pytest.fixture
def pg(pg_url):
    """An open connection inside the test's own schema."""
    from datatrail.platform.db import connect

    with connect(pg_url) as conn:
        yield conn
