"""scripts/platform_demo.py, run against the app in-process instead of over HTTP."""

import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from datatrail.platform.api import create_app  # noqa: E402
from datatrail.platform.store import MemoryStore  # noqa: E402

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "platform_demo.py"


@pytest.fixture
def demo(monkeypatch):
    spec = importlib.util.spec_from_file_location("platform_demo", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    client = TestClient(create_app(checks={}, store=MemoryStore()))

    def call(base, method, path, body=None):
        res = client.request(method, path, json=body)
        return res.status_code, res.json()

    monkeypatch.setattr(module, "call", call)
    return module


def test_demo_passes_against_the_api(demo, capsys):
    assert demo.main(["--base-url", "http://test"]) == 0
    out = capsys.readouterr().out
    assert "POST /scans -> 201" in out
    assert "6. A finding with a raw value is rejected" in out
    assert demo.RAW_VALUE not in out  # the rejection does not echo the value
    assert "Demo passed" in out


def test_demo_fails_loudly_when_the_api_misbehaves(demo, monkeypatch, capsys):
    real_call = demo.call

    def leaky_call(base, method, path, body=None):
        code, data = real_call(base, method, path, body)
        if code == 422:
            return 422, {"detail": [{"input": demo.RAW_VALUE}]}  # an API that echoes input
        return code, data

    monkeypatch.setattr(demo, "call", leaky_call)
    assert demo.main([]) == 1
    assert "echoed the raw value" in capsys.readouterr().err
