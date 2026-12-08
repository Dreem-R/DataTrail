"""Where the platform keeps scans and their findings.

`PostgresStore` is used when DATATRAIL_DATABASE_URL is set (Docker Compose,
production). `MemoryStore` is used otherwise, so `datatrail serve` and the
tests run with no database. Both follow the same rules:

    queued -> running -> done
                     \\-> failed -> queued (retry, at most 3 attempts in all: NFR-08)

Any other move is refused with `InvalidTransition`.
"""

import os
from contextlib import contextmanager
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from datatrail.common.finding import ScannerKind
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


class ScanNotFound(LookupError):
    pass


class InvalidTransition(ValueError):
    pass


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


class MemoryStore:
    """Keeps everything in this process. For tests and running without a database."""

    kind = "memory"

    def __init__(self) -> None:
        self.scans: dict[UUID, Scan] = {}

    def startup(self) -> None:
        pass

    def create_scan(self, data: ScanCreate) -> Scan:
        scan = Scan(id=uuid4(), created_at=_now(), **data.model_dump())
        self.scans[scan.id] = scan
        return scan

    def get_scan(self, scan_id: UUID) -> Scan:
        try:
            return self.scans[scan_id]
        except KeyError:
            raise ScanNotFound(str(scan_id)) from None

    def list_scans(self, project=None, status=None, limit=50) -> list[Scan]:
        scans = [
            s
            for s in self.scans.values()
            if (project is None or s.project == project) and (status is None or s.status == status)
        ]
        return sorted(scans, key=lambda s: s.created_at, reverse=True)[:limit]

    def update_status(self, scan_id: UUID, status: ScanStatus, error: str | None = None) -> Scan:
        scan = self.get_scan(scan_id)
        updated = scan.model_copy(update=plan_transition(scan, status, error))
        self.scans[scan_id] = updated
        return updated


_SCAN_COLUMNS = (
    "id, project, data_source, scanner, status, attempts, error, "
    "created_at, started_at, finished_at"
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
            row = conn.execute(
                f"UPDATE scans SET {sets} WHERE id = %s RETURNING {_SCAN_COLUMNS}",
                (*values, scan_id),
            ).fetchone()
        return Scan.model_validate(row)


def default_store(env: dict[str, str] | None = None) -> Store:
    """PostgreSQL when DATATRAIL_DATABASE_URL is set, otherwise in memory."""
    env = os.environ if env is None else env
    url = env.get(DATABASE_URL_ENV)
    return PostgresStore(url) if url else MemoryStore()
