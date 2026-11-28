"""FastAPI application for the DataTrail platform.

Run it with `datatrail serve`, or `uvicorn datatrail.platform.api:app`.
Week 0 scope: the `/health` endpoint used by Docker Compose and CI. Finding
ingest, scans and the rule engine come in later weeks (ROADMAP section 5).
"""

from fastapi import FastAPI, Response, status

from datatrail import __version__
from datatrail.common import SCHEMA_VERSION
from datatrail.platform.health import Checks, default_checks, overall


def create_app(checks: Checks | None = None) -> FastAPI:
    """Build the app. Tests pass fake `checks`; production reads the environment."""
    app = FastAPI(
        title="DataTrail platform",
        version=__version__,
        description="DPDP data discovery and lineage: platform API.",
    )
    app.state.checks = checks if checks is not None else default_checks()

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
