import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from datatrail.common import Finding  # noqa: E402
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


def _column(scan_id, element, column):
    return {
        "scan_id": scan_id,
        "scanner": "db",
        "scanner_version": "0.1.0",
        "element": element,
        "confidence": 0.9,
        "location": {"kind": "column", "db": "app", "table": "users", "column": column},
        "evidence": {"sampled_rows": 100, "matches": 90},
    }


def _code(scan_id, element, kind):
    location = {"kind": kind, "file": "src/users.ts", "line": 9, "symbol": "req.body.x"}
    if kind == "code_sink":
        location |= {"symbol": "logger.info", "sink_type": "logger"}
    return {
        "scan_id": scan_id,
        "scanner": "code",
        "scanner_version": "0.1.0",
        "element": element,
        "confidence": 0.5,
        "location": location,
        "evidence": {"name_hint": True},
    }


@pytest.fixture
def seeded(client):
    """Two projects: a db scan with 3 findings, a code scan with 2, another project's db scan."""
    ids = {}
    for name, project, scanner in [
        ("db", "fintech", "db"),
        ("code", "fintech", "code"),
        ("other", "lending", "db"),
    ]:
        body = {"project": project, "data_source": name, "scanner": scanner}
        ids[name] = client.post("/scans", json=body).json()["id"]
    batches = {
        "db": [
            _column(ids["db"], "AADHAAR", "aadhaar_no"),
            _column(ids["db"], "PAN", "pan"),
            _column(ids["db"], "MOBILE", "phone"),
        ],
        "code": [
            _code(ids["code"], "EMAIL", "code_field"),
            _code(ids["code"], "EMAIL", "code_sink"),
        ],
        "other": [_column(ids["other"], "PAN", "pan_no")],
    }
    for name, findings in batches.items():
        assert client.post(f"/scans/{ids[name]}/findings", json=findings).status_code == 201
    return ids


def get(client, **params):
    res = client.get("/findings", params=params)
    assert res.status_code == 200, res.text
    return res.json()


def test_lists_everything_oldest_first(client, seeded):
    page = get(client)
    assert page["total"] == 6 and (page["limit"], page["offset"]) == (50, 0)
    ids = [item["id"] for item in page["items"]]
    assert ids == sorted(ids)
    first = page["items"][0]
    assert first["element"] == "AADHAAR" and first["location"]["column"] == "aadhaar_no"
    assert "received_at" in first
    contract = {k: v for k, v in first.items() if k not in ("id", "received_at")}
    Finding.model_validate(contract)  # each item is the Finding as sent, plus id and time


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"element": "PAN"}, 2),
        ({"element": "EMAIL", "location_kind": "code_sink"}, 1),
        ({"scanner": "code"}, 2),
        ({"location_kind": "column"}, 4),
        ({"project": "fintech"}, 5),
        ({"project": "lending", "element": "PAN"}, 1),
        ({"project": "nobody"}, 0),
    ],
)
def test_filters(client, seeded, params, expected):
    assert get(client, **params)["total"] == expected


def test_filter_by_scan(client, seeded):
    page = get(client, scan_id=seeded["code"])
    assert page["total"] == 2
    assert {item["scan_id"] for item in page["items"]} == {seeded["code"]}


def test_pagination(client, seeded):
    first = get(client, limit=4)
    second = get(client, limit=4, offset=4)
    assert (len(first["items"]), len(second["items"])) == (4, 2)
    assert first["total"] == second["total"] == 6
    assert {i["id"] for i in first["items"]}.isdisjoint(i["id"] for i in second["items"])
    assert get(client, offset=100)["items"] == []


@pytest.mark.parametrize(
    "params",
    [
        {"element": "SSN"},
        {"scanner": "ftp"},
        {"location_kind": "table"},
        {"limit": 0},
        {"limit": 501},
        {"offset": -1},
        {"scan_id": "x"},
    ],
)
def test_bad_filters_are_422(client, params):
    assert client.get("/findings", params=params).status_code == 422


def test_failed_scans_drop_out_of_the_inventory(client, seeded):
    client.patch(f"/scans/{seeded['db']}", json={"status": "running"})
    client.patch(f"/scans/{seeded['db']}", json={"status": "failed", "error": "TimeoutError"})
    assert get(client)["total"] == 3
    assert get(client, scan_id=seeded["db"])["total"] == 0
