"""PostgreSQL access for the platform: connections, migrations and lineage queries.

    datatrail migrate                      apply pending migrations
    migrate(conn) -> ["0001", ...]          the same from code (the API runs it at start-up)
    downstream(conn, node_id)               every node reachable from one node

Applied migrations are recorded in `schema_migrations`. An advisory lock makes
two API replicas starting together apply each migration once.
"""

from collections.abc import Iterator
from contextlib import contextmanager

from datatrail.platform.migrations import MIGRATIONS

_LOCK_ID = 7_202_611  # arbitrary, constant: pg_advisory_xact_lock key for migrations


@contextmanager
def connect(url: str, timeout_s: int = 5) -> Iterator:
    """A psycopg connection that commits on success and rolls back on error.

    Server-side prepared statements are off, so the same code works behind a
    transaction-pooling proxy such as PgBouncer, and against PGlite in local tests.
    """
    import psycopg
    from psycopg.rows import dict_row

    with psycopg.connect(
        url, connect_timeout=timeout_s, row_factory=dict_row, prepare_threshold=None
    ) as conn:
        yield conn


def applied(conn) -> list[str]:
    exists = conn.execute("SELECT to_regclass('schema_migrations') AS t").fetchone()["t"]
    if exists is None:
        return []
    return [r["version"] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY 1")]


def migrate(conn) -> list[str]:
    """Apply every migration not yet applied, in order. Returns the versions applied now."""
    done_now = []
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK_ID,))
        conn.execute(
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                   version     text PRIMARY KEY,
                   description text NOT NULL,
                   applied_at  timestamptz NOT NULL DEFAULT now()
               )"""
        )
        already = set(applied(conn))
        for version, description, sql in MIGRATIONS:
            if version in already:
                continue
            conn.execute(sql)
            conn.execute(
                "INSERT INTO schema_migrations (version, description) VALUES (%s, %s)",
                (version, description),
            )
            done_now.append(version)
    return done_now


# Every node reachable from a start node, with the shortest number of hops and
# the edge kinds on that path. `path` stops cycles (same_values runs both ways).
LINEAGE_SQL = """
WITH RECURSIVE reach (id, depth, path, kinds) AS (
    SELECT %(start)s::bigint, 0, ARRAY[%(start)s::bigint], ARRAY[]::text[]
  UNION ALL
    SELECT e.dst, r.depth + 1, r.path || e.dst, r.kinds || e.kind
    FROM reach r
    JOIN edges e ON e.src = r.id
    WHERE r.depth < %(max_depth)s AND NOT e.dst = ANY (r.path)
)
SELECT DISTINCT ON (n.id) n.id, n.kind, n.ref, n.element, r.depth, r.kinds
FROM reach r
JOIN nodes n ON n.id = r.id
WHERE r.depth > 0
ORDER BY n.id, r.depth
"""


def downstream(conn, node_id: int, max_depth: int = 10) -> list[dict]:
    """Nodes that data from `node_id` can reach, nearest first."""
    rows = conn.execute(LINEAGE_SQL, {"start": node_id, "max_depth": max_depth}).fetchall()
    return sorted(rows, key=lambda r: (r["depth"], r["id"]))
