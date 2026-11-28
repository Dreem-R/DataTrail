"""Read-only PostgreSQL source.

Safety measures, in order of strength:
1. Use a dedicated read-only role (see docs/scan-db.md). That's the real guarantee.
2. Every session is opened with default_transaction_read_only=on, so even a
   mistaken write fails.
3. statement_timeout caps how long any one query can load the database.
4. Table and column names always go through psycopg.sql.Identifier, never string
   formatting, so odd or hostile names cannot inject SQL.
"""

from datatrail.scanner.db.sampling import SampleMethod, SamplePlan, fallback_plan, plan_sample
from datatrail.scanner.db.source import Column, Sample, Table

# information_schema.columns.data_type values worth scanning. Types that cannot
# hold the identifiers we detect (boolean, bytea, uuid, json for now) are skipped.
SCANNABLE_TYPES = frozenset(
    {
        "text", "character varying", "character", "citext",
        "integer", "bigint", "numeric",
        "date", "inet",
    }
)  # fmt: skip

SYSTEM_SCHEMAS = ("pg_catalog", "information_schema", "pg_toast")

_TABLES_QUERY = """
SELECT c.table_schema, c.table_name, c.column_name, c.data_type, c.udt_name,
       cls.reltuples::bigint AS estimated_rows
FROM information_schema.columns c
JOIN information_schema.tables t
  ON t.table_schema = c.table_schema AND t.table_name = c.table_name
JOIN pg_catalog.pg_namespace ns ON ns.nspname = c.table_schema
JOIN pg_catalog.pg_class cls ON cls.relnamespace = ns.oid AND cls.relname = c.table_name
WHERE t.table_type = 'BASE TABLE'
  AND c.table_schema <> ALL(%(system)s)
  AND c.table_schema NOT LIKE 'pg\\_temp\\_%%'
  AND (%(schemas)s::text[] IS NULL OR c.table_schema = ANY(%(schemas)s::text[]))
ORDER BY c.table_schema, c.table_name, c.ordinal_position
"""


def _scannable(data_type: str, udt_name: str) -> bool:
    if data_type == "USER-DEFINED":
        return udt_name in SCANNABLE_TYPES
    return data_type in SCANNABLE_TYPES


class PostgresSource:
    """A `DataSource` over one PostgreSQL database."""

    def __init__(self, dsn: str, statement_timeout_ms: int = 30_000, connect_timeout_s: int = 10):
        import psycopg  # imported here so the rest of DataTrail works without the [db] extra

        self._conn = psycopg.connect(
            dsn,
            autocommit=False,
            connect_timeout=connect_timeout_s,
            application_name="datatrail-scanner",
            options=(
                "-c default_transaction_read_only=on "
                f"-c statement_timeout={int(statement_timeout_ms)}"
            ),
        )
        with self._conn.cursor() as cur:
            cur.execute("SELECT current_database()")
            self.database: str = cur.fetchone()[0]
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "PostgresSource":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def tables(self, schemas: list[str] | None = None) -> list[Table]:
        with self._conn.cursor() as cur:
            cur.execute(_TABLES_QUERY, {"system": list(SYSTEM_SCHEMAS), "schemas": schemas})
            rows = cur.fetchall()
        self._conn.rollback()

        grouped: dict[tuple[str, str], tuple[list[Column], int]] = {}
        for schema, table, column, data_type, udt_name, estimated in rows:
            cols, _ = grouped.setdefault((schema, table), ([], estimated))
            if _scannable(data_type, udt_name):
                cols.append(Column(column, data_type))

        return [
            Table(
                schema,
                name,
                tuple(cols),
                estimated if estimated is not None and estimated >= 0 else None,
            )
            for (schema, name), (cols, estimated) in grouped.items()
            if cols
        ]

    def sample(self, table: Table, n: int) -> Sample:
        plan: SamplePlan | None = plan_sample(table.estimated_rows, n)
        method, rows = SampleMethod.FIRST_ROWS, []
        while plan is not None:
            attempt = self._fetch(table, n, plan)
            if not rows or len(attempt) > len(rows):  # keep the fullest sample
                method, rows = plan.method, attempt
            plan = fallback_plan(plan, got=len(attempt), wanted=n)

        names = [c.name for c in table.columns]
        values = {name: [row[i] for row in rows] for i, name in enumerate(names)}
        return Sample(method=method.value, values=values)

    def _fetch(self, table: Table, n: int, plan: SamplePlan) -> list[tuple]:
        from psycopg import sql

        cols = sql.SQL(", ").join(
            sql.SQL("{}::text").format(sql.Identifier(c.name)) for c in table.columns
        )
        target = sql.Identifier(table.schema, table.name)

        if plan.method is SampleMethod.RANDOM:
            query = sql.SQL("SELECT {} FROM {} ORDER BY random() LIMIT {}").format(
                cols, target, sql.Literal(n)
            )
        elif plan.method in (SampleMethod.SYSTEM, SampleMethod.BERNOULLI):
            kind = sql.SQL("SYSTEM" if plan.method is SampleMethod.SYSTEM else "BERNOULLI")
            query = sql.SQL("SELECT {} FROM {} TABLESAMPLE {} ({}) LIMIT {}").format(
                cols, target, kind, sql.Literal(plan.percent), sql.Literal(n)
            )
        else:
            query = sql.SQL("SELECT {} FROM {} LIMIT {}").format(cols, target, sql.Literal(n))

        try:
            with self._conn.cursor() as cur:
                cur.execute(query)
                return cur.fetchall()
        finally:
            self._conn.rollback()
