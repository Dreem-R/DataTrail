"""Where the platform keeps scans and their findings.

`PostgresStore` is used when DATATRAIL_DATABASE_URL is set (Docker Compose,
production). `MemoryStore` is used otherwise, so `datatrail serve` and the
tests run with no database. Both follow the same rules:

    queued -> running -> done
                     \\-> failed -> queued (retry, at most 3 attempts in all: NFR-08)

Any other move is refused with `InvalidTransition`. Findings are accepted only
while a scan is queued or running, and a scan that fails loses the findings it
sent, so a failed run never changes the inventory (NFR-08).
"""

import os
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from datatrail.common.elements import Element
from datatrail.common.finding import Finding, ScannerKind
from datatrail.platform.health import DATABASE_URL_ENV

MAX_ATTEMPTS = 3


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


TRANSITIONS: dict[ScanStatus, set[ScanStatus]] = {
    ScanStatus.QUEUED: {ScanStatus.RUNNING},
    ScanStatus.RUNNING: {ScanStatus.DONE, ScanStatus.FAILED},
    ScanStatus.DONE: set(),
    ScanStatus.FAILED: {ScanStatus.QUEUED},
}


class ScanCreate(BaseModel):
    """What a client sends to start a scan."""

    model_config = ConfigDict(extra="forbid")

    project: str = Field(min_length=1, max_length=200, examples=["fintech-demo"])
    data_source: str = Field(
        min_length=1,
        max_length=500,
        description="What is scanned: a database name, a repository or a log path. "
        "Never a connection string with a password.",
        examples=["app (PostgreSQL)"],
    )
    scanner: ScannerKind


class ScanStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: ScanStatus
    error: str | None = Field(
        default=None, max_length=500, description="Why the scan failed; error type only"
    )


class Scan(BaseModel):
    id: UUID
    project: str
    data_source: str
    scanner: ScannerKind
    status: ScanStatus = ScanStatus.QUEUED
    attempts: int = 0
    error: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    findings: int = Field(default=0, description="Findings stored for this scan so far")


class StoredFinding(Finding):
    """A Finding as the platform stored it: the contract plus its row id and arrival time."""

    id: int
    received_at: datetime


LocationKind = str  # column | code_field | code_sink | log_file


@dataclass(frozen=True)
class FindingFilter:
    """Filters for GET /findings. None means "any"."""

    element: Element | None = None
    scan_id: UUID | None = None
    scanner: ScannerKind | None = None
    location_kind: LocationKind | None = None
    project: str | None = None


class ScanNotFound(LookupError):
    pass


class InvalidTransition(ValueError):
    pass


class ScanClosed(ValueError):
    """Findings sent to a scan that is done or failed."""


class FindingMismatch(ValueError):
    """A finding that does not belong to the scan it was sent to."""

    def __init__(self, index: int, message: str) -> None:
        super().__init__(message)
        self.index = index


OPEN_STATUSES = frozenset({ScanStatus.QUEUED, ScanStatus.RUNNING})


def check_findings(scan: Scan, findings: list[Finding]) -> None:
    """Refuse findings for a closed scan, or that name another scan or scanner."""
    if scan.status not in OPEN_STATUSES:
        raise ScanClosed(f"scan {scan.id} is {scan.status}; findings are no longer accepted")
    for i, f in enumerate(findings):
        if f.scan_id != scan.id:
            raise FindingMismatch(i, f"finding {i} has scan_id {f.scan_id}, not {scan.id}")
        if f.scanner != scan.scanner:
            raise FindingMismatch(
                i,
                f"finding {i} comes from the {f.scanner} scanner, "
                f"but this is a {scan.scanner} scan",
            )


def _now() -> datetime:
    return datetime.now(UTC)


def plan_transition(scan: Scan, new: ScanStatus, error: str | None = None) -> dict:
    """The column changes for moving `scan` to `new`, or InvalidTransition."""
    if new not in TRANSITIONS[scan.status]:
        raise InvalidTransition(f"a {scan.status} scan cannot move to {new}")
    if new is ScanStatus.QUEUED and scan.attempts >= MAX_ATTEMPTS:
        raise InvalidTransition(f"retry limit reached: {MAX_ATTEMPTS} attempts")
    now = _now()
    if new is ScanStatus.RUNNING:
        return {
            "status": new,
            "attempts": scan.attempts + 1,
            "started_at": now,
            "finished_at": None,
            "error": None,
        }
    if new is ScanStatus.DONE:
        return {"status": new, "finished_at": now}
    if new is ScanStatus.FAILED:
        return {"status": new, "finished_at": now, "error": error or "failed"}
    return {"status": new, "started_at": None, "finished_at": None}  # retry


class Store(Protocol):
    kind: str

    def startup(self) -> None: ...
    def create_scan(self, data: ScanCreate) -> Scan: ...
    def get_scan(self, scan_id: UUID) -> Scan: ...
    def list_scans(
        self, project: str | None = None, status: ScanStatus | None = None, limit: int = 50
    ) -> list[Scan]: ...
    def update_status(
        self, scan_id: UUID, status: ScanStatus, error: str | None = None
    ) -> Scan: ...
    def add_findings(self, scan_id: UUID, findings: list[Finding]) -> int: ...
    def list_findings(
        self, filters: FindingFilter, limit: int = 50, offset: int = 0
    ) -> tuple[list[StoredFinding], int]: ...


class MemoryStore:
    """Keeps everything in this process. For tests and running without a database."""

    kind = "memory"

    def __init__(self) -> None:
        self.scans: dict[UUID, Scan] = {}
        self.findings: list[tuple[int, datetime, Finding]] = []  # (id, received_at, finding)

    def _count(self, scan: Scan) -> Scan:
        n = sum(1 for _, _, f in self.findings if f.scan_id == scan.id)
        return scan.model_copy(update={"findings": n})

    def startup(self) -> None:
        pass

    def create_scan(self, data: ScanCreate) -> Scan:
        scan = Scan(id=uuid4(), created_at=_now(), **data.model_dump())
        self.scans[scan.id] = scan
        return scan

    def get_scan(self, scan_id: UUID) -> Scan:
        try:
            return self._count(self.scans[scan_id])
        except KeyError:
            raise ScanNotFound(str(scan_id)) from None

    def list_scans(self, project=None, status=None, limit=50) -> list[Scan]:
        scans = [
            s
            for s in self.scans.values()
            if (project is None or s.project == project) and (status is None or s.status == status)
        ]
        newest = sorted(scans, key=lambda s: s.created_at, reverse=True)[:limit]
        return [self._count(s) for s in newest]

    def update_status(self, scan_id: UUID, status: ScanStatus, error: str | None = None) -> Scan:
        scan = self.get_scan(scan_id)
        updated = scan.model_copy(update=plan_transition(scan, status, error))
        self.scans[scan_id] = updated
        if status is ScanStatus.FAILED:
            self.findings = [r for r in self.findings if r[2].scan_id != scan_id]
        return self.get_scan(scan_id)

    def add_findings(self, scan_id: UUID, findings: list[Finding]) -> int:
        check_findings(self.get_scan(scan_id), findings)
        start = len(self.findings) and self.findings[-1][0]
        now = _now()
        self.findings += [(start + i + 1, now, f) for i, f in enumerate(findings)]
        return self.get_scan(scan_id).findings

    def list_findings(self, filters: FindingFilter, limit: int = 50, offset: int = 0):
        def keep(f: Finding) -> bool:
            return (
                (filters.element is None or f.element == filters.element)
                and (filters.scan_id is None or f.scan_id == filters.scan_id)
                and (filters.scanner is None or f.scanner == filters.scanner)
                and (filters.location_kind is None or f.location.kind == filters.location_kind)
                and (
                    filters.project is None
                    or (
                        f.scan_id in self.scans and self.scans[f.scan_id].project == filters.project
                    )
                )
            )

        matched = [(i, at, f) for i, at, f in self.findings if keep(f)]
        page = matched[offset : offset + limit]
        items = [StoredFinding(**f.model_dump(), id=i, received_at=at) for i, at, f in page]
        return items, len(matched)


_SCAN_COLUMNS = (
    "id, project, data_source, scanner, status, attempts, error, "
    "created_at, started_at, finished_at, "
    "(SELECT count(*) FROM findings f WHERE f.scan_id = scans.id)::int AS findings"
)


class PostgresStore:
    """Scans and findings in PostgreSQL. Migrations run on first use."""

    kind = "postgres"

    def __init__(self, url: str) -> None:
        self._url = url
        self._migrated = False

    @contextmanager
    def _conn(self):
        from datatrail.platform.db import connect, migrate

        with connect(self._url) as conn:
            if not self._migrated:
                migrate(conn)
                self._migrated = True
            yield conn

    def startup(self) -> None:
        with self._conn():
            pass

    def create_scan(self, data: ScanCreate) -> Scan:
        with self._conn() as conn:
            row = conn.execute(
                f"INSERT INTO scans (id, project, data_source, scanner) VALUES (%s, %s, %s, %s) "
                f"RETURNING {_SCAN_COLUMNS}",
                (uuid4(), data.project, data.data_source, data.scanner.value),
            ).fetchone()
        return Scan.model_validate(row)

    def get_scan(self, scan_id: UUID) -> Scan:
        with self._conn() as conn:
            return self._get(conn, scan_id)

    def _get(self, conn, scan_id: UUID, lock: bool = False) -> Scan:
        sql = f"SELECT {_SCAN_COLUMNS} FROM scans WHERE id = %s" + (" FOR UPDATE" if lock else "")
        row = conn.execute(sql, (scan_id,)).fetchone()
        if row is None:
            raise ScanNotFound(str(scan_id))
        return Scan.model_validate(row)

    def list_scans(self, project=None, status=None, limit=50) -> list[Scan]:
        where, params = [], []
        if project is not None:
            where.append("project = %s")
            params.append(project)
        if status is not None:
            where.append("status = %s")
            params.append(ScanStatus(status).value)
        sql = f"SELECT {_SCAN_COLUMNS} FROM scans"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at DESC LIMIT %s"
        with self._conn() as conn:
            rows = conn.execute(sql, (*params, limit)).fetchall()
        return [Scan.model_validate(r) for r in rows]

    def update_status(self, scan_id: UUID, status: ScanStatus, error: str | None = None) -> Scan:
        with self._conn() as conn:
            scan = self._get(conn, scan_id, lock=True)
            changes = plan_transition(scan, status, error)
            sets = ", ".join(f"{col} = %s" for col in changes)
            values = [v.value if isinstance(v, StrEnum) else v for v in changes.values()]
            if status is ScanStatus.FAILED:
                conn.execute("DELETE FROM findings WHERE scan_id = %s", (scan_id,))
            row = conn.execute(
                f"UPDATE scans SET {sets} WHERE id = %s RETURNING {_SCAN_COLUMNS}",
                (*values, scan_id),
            ).fetchone()
        return Scan.model_validate(row)

    def add_findings(self, scan_id: UUID, findings: list[Finding]) -> int:
        from psycopg.types.json import Jsonb

        def dump(model) -> Jsonb | None:
            return None if model is None else Jsonb(model.model_dump(mode="json"))

        rows = [
            (
                f.scan_id,
                f.schema_version,
                f.scanner.value,
                f.scanner_version,
                f.element.value,
                f.confidence,
                f.location.kind,
                dump(f.location),
                dump(f.evidence),
                dump(f.value_signature),
            )
            for f in findings
        ]
        with self._conn() as conn:
            check_findings(self._get(conn, scan_id, lock=True), findings)
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO findings (scan_id, schema_version, scanner, scanner_version, "
                    "element, confidence, location_kind, location, evidence, value_signature) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    rows,
                )
            return self._get(conn, scan_id).findings

    def list_findings(self, filters: FindingFilter, limit: int = 50, offset: int = 0):
        where, params = [], []
        for column, value in (
            ("element", filters.element),
            ("scan_id", filters.scan_id),
            ("scanner", filters.scanner),
            ("location_kind", filters.location_kind),
        ):
            if value is not None:
                where.append(f"{column} = %s")
                params.append(value.value if isinstance(value, StrEnum) else value)
        if filters.project is not None:
            where.append("scan_id IN (SELECT id FROM scans WHERE project = %s)")
            params.append(filters.project)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self._conn() as conn:
            total = conn.execute(f"SELECT count(*) AS n FROM findings{clause}", params).fetchone()
            rows = conn.execute(
                "SELECT id, received_at, schema_version, scan_id, scanner, scanner_version, "
                "element, confidence, location, evidence, value_signature "
                f"FROM findings{clause} ORDER BY id LIMIT %s OFFSET %s",
                (*params, limit, offset),
            ).fetchall()
        return [StoredFinding.model_validate(r) for r in rows], total["n"]


def default_store(env: dict[str, str] | None = None) -> Store:
    """PostgreSQL when DATATRAIL_DATABASE_URL is set, otherwise in memory."""
    env = os.environ if env is None else env
    url = env.get(DATABASE_URL_ENV)
    return PostgresStore(url) if url else MemoryStore()
