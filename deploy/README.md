# Deploy

Owner: **Dhanvant**.

Week 0 target: `docker compose up` starts PostgreSQL, Redis and the FastAPI service with a `/health` endpoint.
Later: a scanner container image, TLS, and the demo instance on Oracle Always Free.

## Files

| File | What |
|---|---|
| `docker-compose.yml` | PostgreSQL 16, Redis 7 and the platform API, each with a health check |
| `Dockerfile.api` | Image for the API: Python 3.12, non-root user, `/health` health check |
| `.env.example` | Passwords and host ports. Copy to `.env` (gitignored) |
| `../.dockerignore` | Keeps `.git`, `.venv`, tests and secrets out of the image |

## Run the stack

Needs Docker Desktop (or Docker Engine with the Compose plugin). From the repository root:

```powershell
Copy-Item deploy\.env.example deploy\.env      # then edit POSTGRES_PASSWORD
docker compose -f deploy/docker-compose.yml up -d --build --wait
curl.exe http://localhost:8000/health
```

`--wait` returns once all three services report healthy. A healthy stack answers:

```json
{"status": "ok", "version": "0.1.0", "schema_version": "0.1.0",
 "checks": {"postgres": {"status": "ok", "latency_ms": 2.1},
            "redis": {"status": "ok", "latency_ms": 0.8}}}
```

If PostgreSQL or Redis is down, `/health` returns **503** with `"status": "error"` and the failing check's error type. Connection URLs (which hold the password) are never echoed.

Stop it with `docker compose -f deploy/docker-compose.yml down`. Add `-v` to delete the database volume as well.

All host ports bind to `127.0.0.1`, so nothing is reachable from the network. If a local PostgreSQL already uses 5432, set `POSTGRES_PORT=5433` in `deploy/.env`.

## The API

Swagger UI is at <http://localhost:8000/docs> and the OpenAPI spec at `/openapi.json`.

| Endpoint | What |
|---|---|
| `GET /health` | Status of the service, PostgreSQL and Redis, and which store is in use |
| `POST /scans` | Register a scan (project, data source, scanner); it starts as `queued` |
| `GET /scans`, `GET /scans/{id}` | Scans, newest first, with status, attempts and the number of findings |
| `PATCH /scans/{id}` | `queued -> running -> done` or `failed`; `failed -> queued` retries, at most 3 attempts |
| `POST /scans/{id}/findings` | Store a batch of Findings, validated against `schemas/finding.schema.json` |
| `GET /findings` | Stored findings; filter by `element`, `scan_id`, `scanner`, `location_kind`, `project`; page with `limit` and `offset` |

The tables (`scans`, `findings`, `nodes`, `edges`) are created by migrations the API applies when it starts. To apply them by hand, run `datatrail migrate`. Without `DATATRAIL_DATABASE_URL` the API keeps everything in memory, which is handy for trying it out but is lost on restart.

A walk-through with sample bodies is in [docs/demo/platform](../docs/demo/platform/README.md).

## Run the API without Docker

```powershell
pip install -e ".[platform,db]"
$env:DATATRAIL_DATABASE_URL = "postgresql://datatrail:change-me@localhost:5432/datatrail"
$env:DATATRAIL_REDIS_URL = "redis://localhost:6379/0"
datatrail serve            # http://127.0.0.1:8000/health, docs at /docs
```

A service whose URL is not set is reported as `"skipped"` and does not fail the health check.

## Using the Compose PostgreSQL for other modules

The database is reachable on `localhost:5432`, so the DB scanner and the eval seed can use it:

```powershell
python eval/seed.py --dsn postgresql://datatrail:change-me@localhost:5432/demo_fintech
$env:DATATRAIL_DSN = "postgresql://datatrail:change-me@localhost:5432/demo_fintech"
datatrail scan-db
```
