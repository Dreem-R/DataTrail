"""Integration tests against a real PostgreSQL.

Skipped unless DATATRAIL_TEST_DSN is set, e.g.
    $env:DATATRAIL_TEST_DSN = "postgresql://postgres:postgres@localhost:5432/postgres"
CI sets it using a Postgres service container. Each run works in its own
throwaway schema and drops it afterwards.
"""

import json
import os
import random
import uuid

import pytest

psycopg = pytest.importorskip("psycopg")

DSN = os.environ.get("DATATRAIL_TEST_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="set DATATRAIL_TEST_DSN to run Postgres tests")

from datatrail.cli import main  # noqa: E402
from datatrail.common.elements import Element  # noqa: E402
from datatrail.detectors.checksums import verhoeff_check_digit  # noqa: E402
from datatrail.scanner.db import PostgresSource, scan  # noqa: E402
from datatrail.scanner.db.source import Table  # noqa: E402

ODD_TABLE = 'odd "name"; drop table x'


def _aadhaar(rng):
    body = str(rng.randint(2 * 10**10, 10**11 - 1))
    return body + verhoeff_check_digit(body)


@pytest.fixture(scope="module")
def schema():
    name = f"dt_test_{uuid.uuid4().hex[:8]}"
    rng = random.Random(11)
    with psycopg.connect(DSN, autocommit=True) as conn:
        odd = psycopg.sql.Identifier(ODD_TABLE).as_string(conn)
        conn.execute(f'CREATE SCHEMA "{name}"')
        conn.execute(
            f"""CREATE TABLE "{name}".customers (
                id bigint, full_name text, aadhaar_no text, mob_no bigint, email_id text,
                pan text, status text, is_active boolean, profile jsonb)"""
        )
        conn.execute(f'CREATE TABLE "{name}".orders (order_id bigint, amount numeric)')
        conn.execute(f'CREATE TABLE "{name}".fresh (contact_email text)')  # never analyzed
        conn.execute(f'CREATE TABLE "{name}".{odd} ("select" text)')
        with conn.cursor() as cur:
            cur.executemany(
                f'INSERT INTO "{name}".customers VALUES (%s,%s,%s,%s,%s,%s,%s,true,%s)',
                [
                    (i, f"Customer {i}", _aadhaar(rng), rng.randint(6 * 10**9, 10**10 - 1),
                     f"c{i}@example.in", f"ABCP{chr(65 + i % 26)}{1000 + i % 9000}K", "active",
                     json.dumps({"k": i}))
                    for i in range(300)
                ],
            )  # fmt: skip
            cur.executemany(
                f'INSERT INTO "{name}".orders VALUES (%s, %s)',
                [
                    (rng.randint(2 * 10**11, 10**12 - 1), rng.randint(1, 9999))
                    for _ in range(20_000)
                ],
            )
            cur.executemany(
                f'INSERT INTO "{name}".fresh VALUES (%s)', [(f"f{i}@mail.com",) for i in range(50)]
            )
            cur.executemany(
                f'INSERT INTO "{name}".{odd} VALUES (%s)',
                [(f"odd{i}@mail.com",) for i in range(50)],
            )
        conn.execute(f'ANALYZE "{name}".customers; ANALYZE "{name}".orders')
    yield name
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute(f'DROP SCHEMA "{name}" CASCADE')


@pytest.fixture
def source():
    with PostgresSource(DSN) as s:
        yield s


def _findings(report):
    return {(f.location.table, f.location.column, f.element) for f in report.findings}


def test_finds_personal_data_columns(source, schema):
    found = _findings(scan(source, schemas=[schema], sample_size=200))
    assert ("customers", "aadhaar_no", Element.AADHAAR) in found
    assert ("customers", "mob_no", Element.MOBILE) in found  # stored as bigint
    assert ("customers", "email_id", Element.EMAIL) in found
    assert ("customers", "pan", Element.PAN) in found
    assert ("customers", "full_name", Element.NAME) in found
    assert not any(col in ("status", "id", "is_active", "profile") for _, col, _ in found)


def test_order_ids_are_not_reported_as_aadhaar(source, schema):
    found = _findings(scan(source, schemas=[schema]))
    assert not any(table == "orders" for table, _, _ in found)


def test_sampling_method_follows_table_size(source, schema):
    tables = {t.name: t for t in source.tables([schema])}
    assert source.sample(tables["customers"], 500).method == "random"
    big = source.sample(tables["orders"], 500)
    assert big.method in ("tablesample_system", "tablesample_bernoulli")
    assert big.row_count == 500


def test_stale_statistics_still_return_rows(source, schema):
    # Pretend the planner thinks `orders` has a billion rows: TABLESAMPLE then
    # returns nothing, so the scanner must fall back to reading the first rows.
    real = {t.name: t for t in source.tables([schema])}["orders"]
    stale = Table(real.schema, real.name, real.columns, estimated_rows=10**9)
    sample = source.sample(stale, 200)
    assert sample.method == "first_rows"
    assert sample.row_count == 200


def test_unanalyzed_table_reads_first_rows(source, schema):
    fresh = {t.name: t for t in source.tables([schema])}["fresh"]
    if fresh.estimated_rows is None:  # autovacuum may have analyzed it already
        assert source.sample(fresh, 20).method == "first_rows"
    assert source.sample(fresh, 20).row_count == 20


def test_skips_unscannable_types(source, schema):
    customers = {t.name: t for t in source.tables([schema])}["customers"]
    names = {c.name for c in customers.columns}
    assert "is_active" not in names and "profile" not in names
    assert {"aadhaar_no", "mob_no", "email_id"} <= names


def test_odd_identifiers_are_quoted_safely(source, schema):
    report = scan(source, schemas=[schema])
    assert not report.errors
    assert (ODD_TABLE, "select") in {(f.location.table, f.location.column) for f in report.findings}


def test_session_is_read_only(source, schema):
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        source._conn.execute(f'CREATE TABLE "{schema}".should_fail (x int)')
    source._conn.rollback()
    assert source._conn.execute("SHOW statement_timeout").fetchone()[0] == "30s"
    source._conn.rollback()


def test_cli_end_to_end(schema, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DATATRAIL_DSN", DSN)
    out = tmp_path / "findings.json"
    assert main(["scan-db", "--schema", schema, "--out", str(out)]) == 0
    findings = json.loads(out.read_text(encoding="utf-8"))
    assert {f["location"]["column"] for f in findings} >= {"aadhaar_no", "email_id"}
    text = out.read_text(encoding="utf-8")
    assert "@example.in" not in text and "Customer 1" not in text  # no raw values
    assert "findings" in capsys.readouterr().err
