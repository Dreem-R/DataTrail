import os

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from datatrail import __version__  # noqa: E402
from datatrail.common import SCHEMA_VERSION  # noqa: E402
from datatrail.platform.api import create_app  # noqa: E402
from datatrail.platform.health import (  # noqa: E402
    CheckResult,
    check_postgres,
    check_redis,
    default_checks,
    overall,
)


def client(**checks) -> TestClient:
    return TestClient(create_app({name: (lambda r=r: r) for name, r in checks.items()}))


def test_health_ok_when_all_checks_pass():
    res = client(postgres=CheckResult("ok", 1.234), redis=CheckResult("ok", 0.5)).get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["version"] == __version__
    assert body["schema_version"] == SCHEMA_VERSION
    assert body["checks"]["postgres"] == {"status": "ok", "latency_ms": 1.2}


def test_health_503_when_a_dependency_is_down():
    res = client(
        postgres=CheckResult("ok", 1.0), redis=CheckResult("error", detail="ConnectionError")
    ).get("/health")
    assert res.status_code == 503
    assert res.json()["status"] == "error"
    assert res.json()["checks"]["redis"]["detail"] == "ConnectionError"


def test_skipped_checks_do_not_fail_health():
    res = client(postgres=CheckResult("skipped", detail="not set")).get("/health")
    assert res.status_code == 200
    assert res.json()["checks"]["postgres"]["status"] == "skipped"


def test_root_points_at_health_and_docs():
    res = client().get("/")
    assert res.json()["health"] == "/health"
    assert client().get("/docs").status_code == 200


def test_overall():
    assert overall({}) == "ok"
    assert overall({"a": CheckResult("ok"), "b": CheckResult("skipped")}) == "ok"
    assert overall({"a": CheckResult("ok"), "b": CheckResult("error")}) == "error"


def test_unset_urls_are_skipped():
    checks = default_checks(env={})
    assert {name: run().status for name, run in checks.items()} == {
        "postgres": "skipped",
        "redis": "skipped",
    }


def test_unreachable_services_report_error_without_leaking_the_url():
    secret = "s3cret-password"
    pg = check_postgres(f"postgresql://u:{secret}@127.0.0.1:1/db", timeout_s=1)
    rd = check_redis(f"redis://:{secret}@127.0.0.1:1/0", timeout_s=0.5)
    for result in (pg, rd):
        assert result.status == "error"
        assert result.latency_ms is None
        assert secret not in (result.detail or "")


@pytest.mark.skipif(
    not os.environ.get("DATATRAIL_TEST_DSN"), reason="needs a PostgreSQL (DATATRAIL_TEST_DSN)"
)
def test_postgres_check_against_a_real_database():
    assert check_postgres(os.environ["DATATRAIL_TEST_DSN"]).status == "ok"
