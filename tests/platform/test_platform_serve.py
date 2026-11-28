import pytest

uvicorn = pytest.importorskip("uvicorn")

from datatrail.cli import main  # noqa: E402


def test_serve_starts_uvicorn_with_the_platform_app(monkeypatch):
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append((app, kw)))

    assert main(["serve", "--host", "0.0.0.0", "--port", "9000"]) == 0
    assert calls == [
        ("datatrail.platform.api:app", {"host": "0.0.0.0", "port": 9000, "reload": False})
    ]


def test_serve_defaults_to_localhost(monkeypatch):
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append(kw))

    assert main(["serve"]) == 0
    assert calls == [{"host": "127.0.0.1", "port": 8000, "reload": False}]


def test_serve_rejects_bad_port(capsys):
    assert main(["serve", "--port", "70000"]) == 2
    assert "--port" in capsys.readouterr().err
