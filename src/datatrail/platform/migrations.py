"""Database migrations for the platform, applied in order by `db.migrate()`.

Each entry is (version, description, SQL). Never edit a migration that has been
merged: add a new one. The SQL is kept in Python so it ships inside the wheel
and the Docker image without extra packaging rules.

Tables (ROADMAP section 2):

    scans      one row per scan: project, data source, scanner, status (FR-04)
    findings   metadata-only Findings, one row each (FR-09, NFR-01)
    nodes      lineage graph nodes: a column, code field, code sink or log file
    edges      lineage graph edges: flows_to, stored_in, same_values, logged_to, sent_to
"""

MIGRATIONS: list[tuple[str, str, str]] = [
    (
        "0001",
        "scans, findings and the lineage graph",
        """
CREATE TABLE scans (
    id           uuid PRIMARY KEY,
    project      text NOT NULL,
    data_source  text NOT NULL,
    scanner      text NOT NULL CHECK (scanner IN ('db', 'code', 'log')),
    status       text NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'done', 'failed')),
    attempts     integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    error        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz
);
CREATE INDEX scans_project_idx ON scans (project, created_at DESC);

-- Metadata only: the Finding contract forbids extra fields, and these columns
-- mirror it, so there is nowhere to put a raw value.
CREATE TABLE findings (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id          uuid NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    schema_version   text NOT NULL,
    scanner          text NOT NULL CHECK (scanner IN ('db', 'code', 'log')),
    scanner_version  text NOT NULL,
    element          text NOT NULL,
    confidence       double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    location_kind    text NOT NULL
                     CHECK (location_kind IN ('column', 'code_field', 'code_sink', 'log_file')),
    location         jsonb NOT NULL,
    evidence         jsonb NOT NULL DEFAULT '{}'::jsonb,
    value_signature  jsonb,
    received_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX findings_scan_idx ON findings (scan_id);
CREATE INDEX findings_element_idx ON findings (element);
CREATE INDEX findings_location_kind_idx ON findings (location_kind);

CREATE TABLE nodes (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind     text NOT NULL CHECK (kind IN ('column', 'code_field', 'code_sink', 'log_file')),
    ref      text NOT NULL,
    element  text[] NOT NULL DEFAULT '{}',
    UNIQUE (kind, ref)
);

CREATE TABLE edges (
    src         bigint NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    dst         bigint NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    kind        text NOT NULL
                CHECK (kind IN ('flows_to', 'stored_in', 'same_values', 'logged_to', 'sent_to')),
    confidence  double precision NOT NULL DEFAULT 1 CHECK (confidence BETWEEN 0 AND 1),
    evidence    jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (src, dst, kind),
    CHECK (src <> dst)
);
CREATE INDEX edges_dst_idx ON edges (dst);
""",
    ),
]
