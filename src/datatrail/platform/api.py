"""FastAPI application for the DataTrail platform.

Run it with `datatrail serve`, or `uvicorn datatrail.platform.api:app`.
Interactive OpenAPI docs are served at /docs (NFR-12).

    GET   /health            service and dependency status
    POST  /scans             register a scan (FR-04)
    GET   /scans[/{id}]      scan status and progress
    PATCH /scans/{id}        move a scan: queued -> running -> done | failed
    POST  /scans/{id}/findings   store metadata-only Findings (FR-09)
    GET   /findings          list findings with filters, paginated (FR-14)
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from datatrail import __version__
from datatrail.common import SCHEMA_VERSION
from datatrail.platform.health import Checks, default_checks, overall
from datatrail.platform.routes import router
from datatrail.platform.store import Store, default_store


def create_app(checks: Checks | None = None, store: Store | None = None) -> FastAPI:
    """Build the app. Tests pass fakes; production reads the environment."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.store.startup()  # PostgreSQL: apply pending migrations
        yield

    app = FastAPI(
        title="DataTrail platform",
        version=__version__,
        description="DPDP data discovery and lineage: platform API. "
        "Findings carry metadata only, never raw personal data.",
        lifespan=lifespan,
    )
    app.state.checks = checks if checks is not None else default_checks()
    app.state.store = store if store is not None else default_store()
    app.include_router(router)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        """422 without the rejected input: a refused finding may hold a raw value (NFR-01)."""
        detail = [
            {"type": e.get("type"), "loc": list(e.get("loc", ())), "msg": e.get("msg")}
            for e in exc.errors()
        ]
        return JSONResponse({"detail": detail}, status_code=status.HTTP_422_UNPROCESSABLE_ENTITY)

    @app.get("/health", tags=["ops"])
    def health(response: Response) -> dict:
        """Service and dependency status. 200 when healthy, 503 when a dependency is down."""
        results = {name: run() for name, run in app.state.checks.items()}
        state = overall(results)
        if state != "ok":
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {
            "status": state,
            "version": __version__,
            "schema_version": SCHEMA_VERSION,
            "store": app.state.store.kind,
            "checks": {name: r.as_dict() for name, r in results.items()},
        }

    @app.get("/", include_in_schema=False)
    def root() -> dict:
        return {
            "service": "datatrail",
            "version": __version__,
            "health": "/health",
            "docs": "/docs",
        }

    return app


app = create_app()
