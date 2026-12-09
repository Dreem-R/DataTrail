import pytest

pytest.importorskip("psycopg")

from psycopg import errors  # noqa: E402

from datatrail.platform.db import applied, downstream, migrate  # noqa: E402
from datatrail.platform.migrations import MIGRATIONS  # noqa: E402

SCAN = "11111111-1111-1111-1111-111111111111"


def test_migrate_creates_the_tables_once(pg):
    assert migrate(pg) == [v for v, _, _ in MIGRATIONS]
    assert migrate(pg) == []  # idempotent
    assert applied(pg) == ["0001"]
    tables = {
        r["table_name"]
        for r in pg.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
        )
    }
    assert {"scans", "findings", "nodes", "edges", "schema_migrations"} <= tables


def test_migration_versions_are_ordered_and_unique():
    versions = [v for v, _, _ in MIGRATIONS]
    assert versions == sorted(versions) and len(set(versions)) == len(versions)


def test_constraints_reject_bad_rows(pg):
    migrate(pg)
    pg.execute(
        "INSERT INTO scans (id, project, data_source, scanner) VALUES (%s, 'p', 'src', 'db')",
        (SCAN,),
    )
    pg.commit()
    bad = [
        "INSERT INTO scans (id, project, data_source, scanner, status) "
        "VALUES (gen_random_uuid(), 'p', 's', 'db', 'paused')",
        "INSERT INTO findings (scan_id, schema_version, scanner, scanner_version, element, "
        f"confidence, location_kind, location) VALUES ('{SCAN}', '0.1.0', 'db', '0.1.0', "
        "'PAN', 1.5, 'column', '{}')",
        "INSERT INTO findings (scan_id, schema_version, scanner, scanner_version, element, "
        "confidence, location_kind, location) VALUES (gen_random_uuid(), '0.1.0', 'db', "
        "'0.1.0', 'PAN', 0.5, 'column', '{}')",
        "INSERT INTO edges (src, dst, kind) VALUES (1, 1, 'flows_to')",
    ]
    for sql in bad:
        with pytest.raises((errors.CheckViolation, errors.ForeignKeyViolation)):
            pg.execute(sql)
        pg.rollback()


def test_deleting_a_scan_removes_its_findings(pg):
    migrate(pg)
    pg.execute(
        "INSERT INTO scans (id, project, data_source, scanner) VALUES (%s, 'p', 'src', 'db')",
        (SCAN,),
    )
    pg.execute(
        "INSERT INTO findings (scan_id, schema_version, scanner, scanner_version, element, "
        "confidence, location_kind, location) VALUES (%s, '0.1.0', 'db', '0.1.0', 'PAN', 0.9, "
        "'column', '{\"kind\": \"column\"}')",
        (SCAN,),
    )
    pg.execute("DELETE FROM scans WHERE id = %s", (SCAN,))
    assert pg.execute("SELECT count(*) AS n FROM findings").fetchone()["n"] == 0


def _graph(pg) -> dict[str, int]:
    """req.body.mobile -> prisma.user.create -> users.mobile_no <-> crm.contacts.phone,
    and the request field is also logged."""
    migrate(pg)
    ids = {}
    for kind, ref in [
        ("code_field", "src/users.ts:9 req.body.mobile"),
        ("code_sink", "src/users.ts:10 prisma.user.create"),
        ("column", "app.public.users.mobile_no"),
        ("column", "crm.public.contacts.phone"),
        ("log_file", "/var/log/app.log"),
        ("column", "app.public.orders.total"),
    ]:
        row = pg.execute(
            "INSERT INTO nodes (kind, ref, element) VALUES (%s, %s, %s) RETURNING id",
            (kind, ref, ["MOBILE"]),
        ).fetchone()
        ids[ref.split()[-1]] = row["id"]
    for src, dst, kind in [
        ("req.body.mobile", "prisma.user.create", "flows_to"),
        ("prisma.user.create", "app.public.users.mobile_no", "stored_in"),
        ("app.public.users.mobile_no", "crm.public.contacts.phone", "same_values"),
        ("crm.public.contacts.phone", "app.public.users.mobile_no", "same_values"),
        ("req.body.mobile", "/var/log/app.log", "logged_to"),
    ]:
        pg.execute(
            "INSERT INTO edges (src, dst, kind) VALUES (%s, %s, %s)", (ids[src], ids[dst], kind)
        )
    return ids


def test_downstream_follows_edges_with_a_recursive_cte(pg):
    ids = _graph(pg)
    got = [(r["ref"], r["depth"], r["kinds"]) for r in downstream(pg, ids["req.body.mobile"])]
    assert got == [
        ("src/users.ts:10 prisma.user.create", 1, ["flows_to"]),
        ("/var/log/app.log", 1, ["logged_to"]),
        ("app.public.users.mobile_no", 2, ["flows_to", "stored_in"]),
        ("crm.public.contacts.phone", 3, ["flows_to", "stored_in", "same_values"]),
    ]  # the same_values cycle back to users.mobile_no is not followed twice


def test_downstream_depth_limit_and_isolated_nodes(pg):
    ids = _graph(pg)
    assert len(downstream(pg, ids["req.body.mobile"], max_depth=1)) == 2
    assert downstream(pg, ids["app.public.orders.total"]) == []


def test_migrate_cli(pg_url, capsys):
    from datatrail.cli import main

    assert main(["migrate", "--database-url", pg_url]) == 0
    assert "applied 0001" in capsys.readouterr().out
    assert main(["migrate", "--database-url", pg_url]) == 0
    out = capsys.readouterr().out
    assert "applied" not in out and "at migration 0001" in out


def test_migrate_cli_errors_never_echo_the_url(monkeypatch, capsys):
    from datatrail.cli import main

    monkeypatch.delenv("DATATRAIL_DATABASE_URL", raising=False)
    assert main(["migrate", "--database-url", ""]) == 2
    secret = "postgresql://u:s3cret@127.0.0.1:1/db"
    assert main(["migrate", "--database-url", secret]) == 1
    assert "s3cret" not in capsys.readouterr().err
