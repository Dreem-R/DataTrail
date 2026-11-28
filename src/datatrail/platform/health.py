"""Dependency checks behind `GET /health`.

Each check talks to one backing service with a short timeout and returns a
`CheckResult`. A service whose URL is not configured is reported as
"skipped", so the API also starts on a laptop with no PostgreSQL or Redis.

Connection URLs come from the environment:

    DATATRAIL_DATABASE_URL   postgresql://user:password@host:5432/dbname
    DATATRAIL_REDIS_URL      redis://host:6379/0

Error messages never include the URL, because it may carry a password.
"""

import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

Status = Literal["ok", "error", "skipped"]

DATABASE_URL_ENV = "DATATRAIL_DATABASE_URL"
REDIS_URL_ENV = "DATATRAIL_REDIS_URL"
DEFAULT_TIMEOUT_S = 2.0


@dataclass(frozen=True)
class CheckResult:
    status: Status
    latency_ms: float | None = None
    detail: str | None = None

    def as_dict(self) -> dict:
        out: dict = {"status": self.status}
        if self.latency_ms is not None:
            out["latency_ms"] = round(self.latency_ms, 1)
        if self.detail:
            out["detail"] = self.detail
        return out


def _timed(probe: Callable[[], None]) -> CheckResult:
    start = time.perf_counter()
    try:
        probe()
    except Exception as exc:  # any failure means "unhealthy", never a crash
        return CheckResult("error", detail=f"{type(exc).__name__}: {_first_line(exc)}"[:200])
    return CheckResult("ok", latency_ms=(time.perf_counter() - start) * 1000)


def _first_line(exc: Exception) -> str:
    text = str(exc).strip()
    return text.splitlines()[0] if text else ""


def check_postgres(url: str | None, timeout_s: float = DEFAULT_TIMEOUT_S) -> CheckResult:
    """Open a connection and run `SELECT 1`."""
    if not url:
        return CheckResult("skipped", detail=f"{DATABASE_URL_ENV} not set")

    def probe() -> None:
        import psycopg

        with psycopg.connect(url, connect_timeout=max(1, int(timeout_s))) as conn:
            conn.execute("SELECT 1").fetchone()

    return _timed(probe)


def check_redis(url: str | None, timeout_s: float = DEFAULT_TIMEOUT_S) -> CheckResult:
    """Send `PING`."""
    if not url:
        return CheckResult("skipped", detail=f"{REDIS_URL_ENV} not set")

    def probe() -> None:
        import redis

        client = redis.Redis.from_url(
            url, socket_connect_timeout=timeout_s, socket_timeout=timeout_s
        )
        try:
            if not client.ping():
                raise RuntimeError("PING did not return PONG")
        finally:
            client.close()

    return _timed(probe)


Checks = dict[str, Callable[[], CheckResult]]


def default_checks(env: dict[str, str] | None = None) -> Checks:
    """The checks the service runs, configured from environment variables."""
    env = os.environ if env is None else env
    db_url = env.get(DATABASE_URL_ENV)
    redis_url = env.get(REDIS_URL_ENV)
    return {
        "postgres": lambda: check_postgres(db_url),
        "redis": lambda: check_redis(redis_url),
    }


def overall(results: dict[str, CheckResult]) -> Status:
    """Overall status: error if any check failed, otherwise ok. Skipped checks do not fail."""
    return "error" if any(r.status == "error" for r in results.values()) else "ok"
