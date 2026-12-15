"""The two demo apps, end to end, against what was planted in them; and the web app."""

import json
import shutil
import time
from collections import defaultdict
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter", reason="needs the code extra")

from datatrail.audit import sandbox  # noqa: E402
from datatrail.audit.engine import Audit  # noqa: E402

DEMO = Path(__file__).resolve().parents[2] / "demo"
TRUTH = json.loads((DEMO / "ground_truth.json").read_text("utf-8"))
needs_sandbox = pytest.mark.skipif(
    sandbox.available() is not None, reason=f"sandbox: {sandbox.available()}"
)
APPS = [pytest.param("paisapal", marks=needs_sandbox), "tutornest"]


@pytest.mark.parametrize("app", APPS)
def test_audit_finds_exactly_what_was_planted(app):
    truth = TRUTH[app]
    job = Audit(DEMO / app)
    report = job.run()
    assert {k: s["status"] for k, s in job.stores.items()} == truth["stores"]
    sinks = defaultdict(set)
    for f in job.flows.flows:
        if f.sink.kind in ("log", "service"):
            sinks[f.sink.target].add(f.taint.element.value)
    assert {k: sorted(v) for k, v in sinks.items()} == truth["sinks"]
    keys = [i["where"][0]["file"] for i in report["issues"] if "master key" in i["title"]]
    assert keys == ([truth["master_key_file"]] if truth["master_key_file"] else [])
    assert report["limits"] == []
    json.dumps(report)


@needs_sandbox
def test_only_real_attacks_are_called_proved():
    """A setting we read, or rules we simulated, must not be presented as an attack."""
    how = {i["store"]: i["status"] for i in Audit(DEMO / "paisapal").run()["issues"] if i["store"]}
    assert how["kyc_documents"] == "proved"
    assert how["files:kyc-docs"] == "setting"
    firebase = Audit(DEMO / "tutornest").run()["issues"]
    assert {i["status"] for i in firebase if i["rule"] == "SEC-ACCESS"} == {"simulated"}


@pytest.mark.parametrize("app", APPS)
def test_no_key_is_ever_shown(app):
    text = json.dumps(Audit(DEMO / app).run())
    assert "FAKE-SIGNATURE" not in text


@needs_sandbox
def test_the_fixed_app_passes_its_next_audit(tmp_path):
    """Save the generated migration into the app and audit the whole thing again."""
    app = tmp_path / "paisapal"
    shutil.copytree(DEMO / "paisapal", app)
    job = Audit(app)
    job.run()
    proof = job.prove_fix()
    assert proof["closed"] == len(proof["results"]) == 5
    (app / "supabase/migrations/20990101000000_fix.sql").write_text(
        proof["files"][0]["text"], encoding="utf-8"
    )
    again = Audit(app).run()
    assert again["exposure"]["stranger"] == again["exposure"]["member"] == 0
    assert not [i for i in again["issues"] if i["rule"] == "SEC-ACCESS"]


def client():
    pytest.importorskip("fastapi", reason="needs the platform extra")
    from fastapi.testclient import TestClient

    from datatrail.audit.web import create_app

    return TestClient(create_app())


def wait(http, source: str) -> tuple[str, str]:
    job = http.post("/api/audits", json={"source": source}).json()["id"]
    for _ in range(200):
        r = http.get(f"/api/audits/{job}")
        if r.status_code == 200 or r.json()["detail"] != "still running":
            return job, r
        time.sleep(0.1)
    raise AssertionError("the audit did not finish")


def test_web_runs_a_demo_and_proves_the_fix():
    http = client()
    assert http.get("/").status_code == 200
    assert {d["id"] for d in http.get("/api/setup").json()["demos"]} == {"paisapal", "tutornest"}
    job, r = wait(http, "tutornest")
    assert r.json()["exposure"]["stranger"] > 0
    proof = http.post(f"/api/audits/{job}/fix").json()
    assert proof["closed"] == len(proof["results"])
    assert "event: end" in http.get(f"/api/audits/{job}/events").text


@pytest.mark.parametrize("source", ["nope", "C:/does/not/exist", "--upload-pack=x", "../.."])
def test_web_explains_a_bad_source(source):
    _, r = wait(client(), source)
    assert r.status_code == 409
    assert "GitHub link or the full path" in r.json()["detail"]


def test_web_refuses_other_hosts():
    """A page on the internet must not be able to reach this through DNS tricks."""
    assert client().get("/api/setup", headers={"host": "evil.example"}).status_code == 400
