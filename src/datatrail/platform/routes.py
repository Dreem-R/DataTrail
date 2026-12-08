"""HTTP routes for scans (FR-04) and the findings they send (FR-09)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Body, HTTPException, Query, Request, Response, status
from pydantic import BaseModel

from datatrail.common import Finding
from datatrail.platform.store import (
    FindingMismatch,
    InvalidTransition,
    Scan,
    ScanClosed,
    ScanCreate,
    ScanNotFound,
    ScanStatus,
    ScanStatusUpdate,
    Store,
)

router = APIRouter()

MAX_FINDINGS_PER_REQUEST = 5000


class FindingsAccepted(BaseModel):
    scan_id: UUID
    accepted: int
    total: int  # findings stored for this scan so far


def _store(request: Request) -> Store:
    return request.app.state.store


def _scan_or_404(store: Store, scan_id: UUID) -> Scan:
    try:
        return store.get_scan(scan_id)
    except ScanNotFound:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"scan {scan_id} not found") from None


@router.post("/scans", status_code=status.HTTP_201_CREATED, tags=["scans"])
def create_scan(body: ScanCreate, request: Request, response: Response) -> Scan:
    """Register a scan. It starts as `queued`; the scanner moves it on with PATCH."""
    scan = _store(request).create_scan(body)
    response.headers["Location"] = f"/scans/{scan.id}"
    return scan


@router.get("/scans", tags=["scans"])
def list_scans(
    request: Request,
    project: str | None = None,
    scan_status: Annotated[ScanStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> list[Scan]:
    """Most recent scans first."""
    return _store(request).list_scans(project=project, status=scan_status, limit=limit)


@router.get("/scans/{scan_id}", tags=["scans"])
def get_scan(scan_id: UUID, request: Request) -> Scan:
    """A scan's status and progress."""
    return _scan_or_404(_store(request), scan_id)


@router.patch(
    "/scans/{scan_id}",
    tags=["scans"],
    responses={404: {"description": "No such scan"}, 409: {"description": "Move not allowed"}},
)
def update_scan_status(scan_id: UUID, body: ScanStatusUpdate, request: Request) -> Scan:
    """Move a scan along: queued -> running -> done or failed; failed -> queued to retry
    (at most 3 attempts in all)."""
    store = _store(request)
    try:
        return store.update_status(scan_id, body.status, body.error)
    except ScanNotFound:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"scan {scan_id} not found") from None
    except InvalidTransition as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None


@router.post(
    "/scans/{scan_id}/findings",
    status_code=status.HTTP_201_CREATED,
    tags=["findings"],
    responses={
        404: {"description": "No such scan"},
        409: {"description": "The scan is done or failed"},
        422: {"description": "A finding breaks the contract or belongs to another scan"},
    },
)
def add_findings(
    scan_id: UUID,
    request: Request,
    findings: Annotated[list[Finding], Body(max_length=MAX_FINDINGS_PER_REQUEST)],
) -> FindingsAccepted:
    """Store a batch of findings for a queued or running scan.

    Each item is validated against the Finding contract (schemas/finding.schema.json).
    Unknown fields are refused, so a raw value can never be stored (FR-09, NFR-01).
    The batch is stored whole or not at all.
    """
    store = _store(request)
    try:
        total = store.add_findings(scan_id, findings)
    except ScanNotFound:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"scan {scan_id} not found") from None
    except ScanClosed as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    except FindingMismatch as exc:
        detail = [{"loc": ["body", exc.index], "msg": str(exc), "type": "finding_mismatch"}]
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail) from None
    return FindingsAccepted(scan_id=scan_id, accepted=len(findings), total=total)
