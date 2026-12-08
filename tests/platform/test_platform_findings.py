from uuid import uuid4

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from datatrail.platform.api import create_app  # noqa: E402
from datatrail.platform.store import MemoryStore, PostgresStore  # noqa: E402


@pytest.fixture(params=["memory", "postgres"])
def client(request):
    if request.param == "memory":
        store = MemoryStore()
    else:
        store = PostgresStore(request.getfixturevalue("pg_url"))
    with TestClient(create_app(checks={}, store=store)) as c:
        yield c


def new_scan(client, scanner="db") -> str:
    body = {"project": "fintech-demo", "data_source": "app", "scanner": scanner}
    return client.post("/scans", json=body).json()["id"]


def column_finding(scan_id: str, **overrides) -> dict:
    data = {
        "scan_id": scan_id,
        "scanner": "db",
        "scanner_version": "0.1.0",
        "element": "AADHAAR",
        "confidence": 0.93,
        "location": {"kind": "column", "db": "app", "table": "users", "column": "aadhaar_no"},
        "evidence": {"sampled_rows": 500, "matches": 212, "validator": "verhoeff"},
        "value_signature": {"minhash": [1, 2, 3], "salt_id": "k1"},
    }
    data.update(overrides)
    return data


def code_sink_finding(scan_id: str) -> dict:
    return column_finding(
        scan_id,
        scanner="code",
        element="EMAIL",
        confidence=0.5,
        location={
            "kind": "code_sink",
            "file": "src/routes/users.ts",
            "line": 11,
            "symbol": "logger.info",
            "sink_type": "logger",
        },
        evidence={"name_hint": True},
        value_signature=None,
    )


def post(client, scan_id, findings):
    return client.post(f"/scans/{scan_id}/findings", json=findings)


def test_findings_are_stored_and_counted_on_the_scan(client):
    scan_id = new_scan(client)
    res = post(client, scan_id, [column_finding(scan_id), column_finding(scan_id, element="PAN")])
    assert res.status_code == 201
    assert res.json() == {"scan_id": scan_id, "accepted": 2, "total": 2}
    assert post(client, scan_id, [column_finding(scan_id)]).json()["total"] == 3
    assert client.get(f"/scans/{scan_id}").json()["findings"] == 3


def test_code_findings_for_a_code_scan(client):
    scan_id = new_scan(client, scanner="code")
    assert post(client, scan_id, [code_sink_finding(scan_id)]).status_code == 201


def test_a_raw_value_field_is_rejected_and_nothing_is_stored(client):
    scan_id = new_scan(client)
    leaky = column_finding(scan_id, value="2345 6789 0123")
    res = post(client, scan_id, [column_finding(scan_id), leaky])
    assert res.status_code == 422
    errors = res.json()["detail"]
    assert errors[0]["type"] == "extra_forbidden"
    assert errors[0]["loc"][:2] == ["body", 1]
    assert "2345" not in res.text  # the rejected value is not echoed back
    assert client.get(f"/scans/{scan_id}").json()["findings"] == 0


@pytest.mark.parametrize(
    "change",
    [
        {"element": "SSN"},
        {"confidence": 1.5},
        {"location": {"kind": "column", "db": "app", "table": "users"}},  # no column
        {"location": {"kind": "column", "db": "a", "table": "t", "column": "c", "sample": "x"}},
        {"evidence": {"matches": -1}},
    ],
)
def test_contract_violations_are_rejected(client, change):
    scan_id = new_scan(client)
    assert post(client, scan_id, [column_finding(scan_id, **change)]).status_code == 422


def test_findings_must_belong_to_this_scan_and_scanner(client):
    scan_id = new_scan(client)
    other = str(uuid4())
    res = post(client, scan_id, [column_finding(scan_id), column_finding(other)])
    assert res.status_code == 422
    assert res.json()["detail"][0]["loc"] == ["body", 1]
    assert f"not {scan_id}" in res.json()["detail"][0]["msg"]

    res = post(client, scan_id, [code_sink_finding(scan_id)])
    assert res.status_code == 422
    assert "code scanner" in res.json()["detail"][0]["msg"]


def test_unknown_scan_is_404(client):
    missing = str(uuid4())
    assert post(client, missing, [column_finding(missing)]).status_code == 404


def test_closed_scans_refuse_findings(client):
    scan_id = new_scan(client)
    client.patch(f"/scans/{scan_id}", json={"status": "running"})
    assert post(client, scan_id, [column_finding(scan_id)]).status_code == 201
    client.patch(f"/scans/{scan_id}", json={"status": "done"})
    res = post(client, scan_id, [column_finding(scan_id)])
    assert res.status_code == 409 and "no longer accepted" in res.json()["detail"]


def test_a_failed_scan_loses_its_findings_but_others_keep_theirs(client):
    kept, failed = new_scan(client), new_scan(client)
    for scan_id in (kept, failed):
        client.patch(f"/scans/{scan_id}", json={"status": "running"})
        post(client, scan_id, [column_finding(scan_id)])
    client.patch(f"/scans/{failed}", json={"status": "failed", "error": "TimeoutError"})
    assert client.get(f"/scans/{failed}").json()["findings"] == 0
    assert client.get(f"/scans/{kept}").json()["findings"] == 1

    # A retry starts from empty and can send findings again.
    client.patch(f"/scans/{failed}", json={"status": "queued"})
    assert post(client, failed, [column_finding(failed)]).json()["total"] == 1


def test_empty_batch_and_batch_limit(client):
    scan_id = new_scan(client)
    assert post(client, scan_id, []).json() == {"scan_id": scan_id, "accepted": 0, "total": 0}
    too_many = [column_finding(scan_id)] * 5001
    assert post(client, scan_id, too_many).status_code == 422


def test_openapi_shows_the_finding_contract(client):
    spec = client.get("/openapi.json").json()
    body = spec["paths"]["/scans/{scan_id}/findings"]["post"]["requestBody"]
    assert "Finding" in str(body)
    assert "Finding" in spec["components"]["schemas"]
