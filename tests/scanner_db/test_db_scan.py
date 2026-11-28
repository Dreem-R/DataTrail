"""scan() over an in-memory source: no database needed."""

from uuid import UUID

from datatrail.cli import main
from datatrail.common.elements import Element
from datatrail.common.finding import Finding
from datatrail.scanner.db import scan
from datatrail.scanner.db.source import Column, Sample, Table

EMAILS = [f"person{i}@example.org" for i in range(40)]
MOBILES = [f"+91 98{i:08d}" for i in range(40)]


class FakeSource:
    database = "fake"

    def __init__(
        self, tables: dict[Table, dict[str, list[str | None]]], broken: set[str] = frozenset()
    ):
        self._tables = tables
        self._broken = broken
        self.sampled_with: list[int] = []

    def tables(self, schemas=None):
        return [t for t in self._tables if schemas is None or t.schema in schemas]

    def sample(self, table, n):
        self.sampled_with.append(n)
        if table.name in self._broken:
            raise PermissionError("permission denied for table")
        return Sample("random", {k: v[:n] for k, v in self._tables[table].items()})


def table(name, *cols, schema="public"):
    return Table(schema, name, tuple(Column(c, "text") for c in cols), 40)


USERS = table("users", "email", "mobile", "status")
AUDIT = table("audit", "actor_email", schema="ops")
SECRET = table("secret", "x")

SOURCE_TABLES = {
    USERS: {"email": EMAILS, "mobile": MOBILES, "status": ["active"] * 40},
    AUDIT: {"actor_email": EMAILS},
    SECRET: {"x": ["?"]},
}


def test_scan_produces_contract_valid_findings():
    report = scan(FakeSource(SOURCE_TABLES), sample_size=25)
    assert isinstance(report.scan_id, UUID)
    assert (report.tables_scanned, report.columns_scanned) == (3, 5)

    found = {(f.location.table, f.location.column): f for f in report.findings}
    assert found[("users", "email")].element is Element.EMAIL
    assert found[("users", "mobile")].element is Element.MOBILE
    assert ("users", "status") not in found
    for f in report.findings:
        Finding.model_validate_json(f.model_dump_json())  # round-trips through the contract
        assert f.location.db == "fake"
        assert f.evidence.sampled_rows == 25


def test_scan_output_never_contains_sampled_values():
    report = scan(FakeSource(SOURCE_TABLES))
    dumped = "".join(f.model_dump_json() for f in report.findings)
    for value in EMAILS + MOBILES:
        assert value not in dumped


def test_one_failing_table_does_not_stop_the_scan():
    report = scan(FakeSource(SOURCE_TABLES, broken={"secret"}))
    assert "public.secret" in report.errors
    assert "permission denied" in report.errors["public.secret"]
    assert report.tables_scanned == 2


def test_schema_filter_and_sample_size_are_passed_through():
    source = FakeSource(SOURCE_TABLES)
    report = scan(source, schemas=["ops"], sample_size=7)
    assert [f.location.table for f in report.findings] == ["audit"]
    assert source.sampled_with == [7]


def test_on_table_callback_sees_every_table():
    seen = []
    scan(FakeSource(SOURCE_TABLES), on_table=seen.append)
    assert seen == [USERS, AUDIT, SECRET]


def test_cli_scan_db_needs_a_dsn(monkeypatch, capsys):
    monkeypatch.delenv("DATATRAIL_DSN", raising=False)
    assert main(["scan-db"]) == 2
    assert "DATATRAIL_DSN" in capsys.readouterr().err


def test_cli_scan_db_validates_options(capsys):
    assert main(["scan-db", "--dsn", "postgresql://x", "--min-confidence", "2"]) == 2
