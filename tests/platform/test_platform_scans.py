from uuid import uuid4

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from datatrail.platform.api import create_app  # noqa: E402
from datatrail.platform.store import MemoryStore, PostgresStore, default_store  # noqa: E402

NEW_SCAN = {"project": "fintech-demo", "data_source": "app (PostgreSQL)", "scanner": "db"}


@pytest.fixture(params=["memory", "postgres"])
def store(request):
    if request.param == "memory":
        return MemoryStore()
    return PostgresStore(request.getfixturevalue("pg_url"))


@pytest.fixture
def client(store):
    with TestClient(create_app(checks={}, store=store)) as c:
        yield c


def _move(client, scan_id, status, **extra):
    return client.patch(f"/scans/{scan_id}", json={"status": status, **extra})


def test_create_scan_starts_queued(client):
    res = client.post("/scans", json=NEW_SCAN)
    assert res.status_code == 201
    scan = res.json()
    assert res.headers["location"] == f"/scans/{scan['id']}"
    assert {k: scan[k] for k in NEW_SCAN} == NEW_SCAN
    assert (scan["status"], scan["attempts"], scan["started_at"]) == ("queued", 0, None)
    assert client.get(f"/scans/{scan['id']}").json() == scan


@pytest.mark.parametrize(
    "body",
    [
        {**NEW_SCAN, "scanner": "ftp"},
        {**NEW_SCAN, "project": ""},
        {k: v for k, v in NEW_SCAN.items() if k != "data_source"},
        {**NEW_SCAN, "password": "hunter2"},  # unknown fields are refused
    ],
)
def test_create_scan_validates_input(client, body):
    assert client.post("/scans", json=body).status_code == 422


def test_unknown_scan_is_404(client):
    missing = uuid4()
    assert client.get(f"/scans/{missing}").status_code == 404
    assert _move(client, missing, "running").status_code == 404
    assert client.get("/scans/not-a-uuid").status_code == 422


def test_status_moves_queued_running_done(client):
    scan_id = client.post("/scans", json=NEW_SCAN).json()["id"]
    running = _move(client, scan_id, "running").json()
    assert (running["status"], running["attempts"]) == ("running", 1)
    assert running["started_at"] is not None
    done = _move(client, scan_id, "done").json()
    assert done["status"] == "done" and done["finished_at"] is not None
    assert _move(client, scan_id, "running").status_code == 409  # done is final


def test_failed_scans_can_be_retried_three_times(client):
    scan_id = client.post("/scans", json=NEW_SCAN).json()["id"]
    for attempt in (1, 2, 3):
        assert _move(client, scan_id, "running").json()["attempts"] == attempt
        failed = _move(client, scan_id, "failed", error="TimeoutError").json()
        assert (failed["status"], failed["error"]) == ("failed", "TimeoutError")
        retry = _move(client, scan_id, "queued")
        if attempt < 3:
            assert retry.status_code == 200 and retry.json()["status"] == "queued"
    assert retry.status_code == 409
    assert "retry limit" in retry.json()["detail"]


@pytest.mark.parametrize(("start", "target"), [("queued", "done"), ("queued", "failed")])
def test_skipping_a_step_is_refused(client, start, target):
    scan_id = client.post("/scans", json=NEW_SCAN).json()["id"]
    res = _move(client, scan_id, target)
    assert res.status_code == 409
    assert f"a {start} scan cannot move to {target}" in res.json()["detail"]


def test_list_scans_filters_and_orders_newest_first(client):
    a = client.post("/scans", json=NEW_SCAN).json()["id"]
    b = client.post("/scans", json={**NEW_SCAN, "project": "other"}).json()["id"]
    c = client.post("/scans", json={**NEW_SCAN, "scanner": "code"}).json()["id"]
    _move(client, c, "running")
    assert [s["id"] for s in client.get("/scans").json()] == [c, b, a]
    assert [s["id"] for s in client.get("/scans?project=fintech-demo").json()] == [c, a]
    assert [s["id"] for s in client.get("/scans?status=running").json()] == [c]
    assert len(client.get("/scans?limit=1").json()) == 1


def test_health_reports_the_store(client, store):
    assert client.get("/health").json()["store"] == store.kind


def test_default_store_follows_the_environment():
    assert default_store(env={}).kind == "memory"
    assert default_store(env={"DATATRAIL_DATABASE_URL": "postgresql://x"}).kind == "postgres"


def test_openapi_documents_the_scan_routes(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert {"post", "get"} <= set(paths["/scans"])
    assert {"get", "patch"} <= set(paths["/scans/{scan_id}"])
