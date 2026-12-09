"""Static checks that deploy/ stays in step with the code. Docker is not needed."""

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

from datatrail.platform.health import DATABASE_URL_ENV, REDIS_URL_ENV  # noqa: E402

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"


@pytest.fixture(scope="module")
def compose() -> dict:
    return yaml.safe_load((DEPLOY / "docker-compose.yml").read_text(encoding="utf-8"))


def test_stack_has_postgres_redis_and_api(compose):
    assert set(compose["services"]) == {"postgres", "redis", "api"}
    for name in ("postgres", "redis"):
        assert "healthcheck" in compose["services"][name]


def test_api_waits_for_healthy_dependencies(compose):
    depends = compose["services"]["api"]["depends_on"]
    assert depends == {
        "postgres": {"condition": "service_healthy"},
        "redis": {"condition": "service_healthy"},
    }


def test_api_gets_the_urls_the_health_checks_read(compose):
    env = compose["services"]["api"]["environment"]
    assert env[DATABASE_URL_ENV].startswith("postgresql://")
    assert "@postgres:5432/" in env[DATABASE_URL_ENV]
    assert env[REDIS_URL_ENV] == "redis://redis:6379/0"


def test_host_ports_bind_to_localhost_only(compose):
    for name, service in compose["services"].items():
        for port in service.get("ports", []):
            assert port.startswith("127.0.0.1:"), f"{name} publishes {port} on all interfaces"


def test_dockerfile_runs_serve_as_non_root():
    dockerfile = (DEPLOY / "Dockerfile.api").read_text(encoding="utf-8")
    assert "USER datatrail" in dockerfile
    assert '"datatrail", "serve", "--host", "0.0.0.0"' in dockerfile
    assert "/health" in dockerfile  # image health check


def test_env_example_has_no_real_secret():
    example = (DEPLOY / ".env.example").read_text(encoding="utf-8")
    assert "POSTGRES_PASSWORD=change-me" in example


ROOT = DEPLOY.parent


@pytest.fixture(scope="module")
def ci() -> dict:
    return yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))


def test_ci_installs_every_module_extra(ci):
    import re
    import tomllib

    extras = set(
        tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["optional-dependencies"]
    )
    install = next(s["run"] for s in ci["jobs"]["python"]["steps"] if s.get("name") == "Install")
    installed = set(re.search(r"\.\[([^\]]+)\]", install).group(1).split(","))
    # nlp (spaCy) has no tests yet; add it here and in ci.yml when it does.
    assert installed == extras - {"nlp"}


def test_ci_fails_when_tests_skip_for_a_missing_dependency(ci):
    names = [s.get("name") for s in ci["jobs"]["python"]["steps"]]
    assert "Every module's tests ran" in names
    assert ci["jobs"]["python"]["env"]["DATATRAIL_TEST_DSN"].startswith("postgresql://")
