# Demo: one-command stack, and Swagger accepts a sample finding (SCRUM-29)

The platform stores what the scanners find, and nothing else. This demo shows the API's whole path:

1. Start the stack with one command.
2. Create a scan.
3. Send a finding and read it back.
4. Watch a finding that carries a raw value get refused.

All data is synthetic.

## 1. Start the stack

From the repository root, with Docker Desktop running:

```powershell
Copy-Item deploy\.env.example deploy\.env      # then edit POSTGRES_PASSWORD
docker compose -f deploy/docker-compose.yml up -d --build --wait
```

This starts PostgreSQL, Redis and the API. On its first start the API creates its tables (migration `0001`); you can also run `datatrail migrate` yourself. Check that the stack is healthy: <http://localhost:8000/health> should return `"status": "ok"` and `"store": "postgres"`.

## 2. In Swagger (<http://localhost:8000/docs>)

| Step | Endpoint | Body | Expect |
|---|---|---|---|
| Create a scan | `POST /scans` | `{"project": "fintech-demo", "data_source": "demo_fintech", "scanner": "db"}` | **201**; copy the `id` |
| Start it | `PATCH /scans/{scan_id}` | `{"status": "running"}` | **200**, `attempts: 1` |
| Send a finding | `POST /scans/{scan_id}/findings` | [sample-finding.json](sample-finding.json), with the scan id pasted in | **201**, `accepted: 1` |
| Read it back | `GET /findings`, with `scan_id` | none | **200**, `total: 1`, the same location and evidence |
| Send a raw value | `POST /scans/{scan_id}/findings` | [leaky-finding.json](leaky-finding.json): the sample plus `"value": "2345 6789 0123"` | **422** `extra_forbidden`, and `GET /findings` still shows 1 |
| Finish | `PATCH /scans/{scan_id}` | `{"status": "done"}` | **200**, `findings: 1` |

The 422 response names the refused field (`body → 0 → value`) but never repeats the value. FastAPI's default error would have echoed it back, so the API strips it.

## 3. Or run it as a script

```powershell
python scripts/platform_demo.py --base-url http://localhost:8000
```

The script runs the same steps and stops at the first unexpected response. CI runs it against the Docker Compose stack on every pull request (the `compose` job), so this demo is checked on each change.

## Recorded run

[run.txt](run.txt) is the script's output from 8 Dec 2026, against `datatrail serve` backed by PostgreSQL. Docker is not installed on the machine used, so the API ran directly and connected to PGlite, a PostgreSQL build that runs under Node. The CI `compose` job repeats the same run against the real `postgres:16` container.

| Step | Result |
|---|---|
| `GET /health` | 200, `store: postgres`, postgres ok |
| `POST /scans` | 201, status `queued` |
| `PATCH` to running | 200, attempts 1 |
| `POST` the sample finding | 201, accepted 1 |
| `GET /findings?scan_id=…` | 200, total 1, location `demo_fintech.public.customers.aadhaar_no` |
| `POST` the finding with a raw value | 422 `extra_forbidden`, value not echoed, nothing stored |
| `PATCH` to done | 200, findings 1 |

## What this shows

| Requirement | Where |
|---|---|
| FR-04: start a scan and see its status | `POST /scans`, `GET /scans/{id}`, `PATCH /scans/{id}` |
| FR-09 / NFR-01: metadata only, never raw values | the 422 for the raw value; the `findings` table has no column a value could go in |
| NFR-08: a failed scan does not change earlier results; up to 3 attempts | a failed scan's findings are dropped; `failed → queued` is refused after 3 attempts |
| NFR-12: OpenAPI | `/docs` and `/openapi.json` |
| NFR-13: runs with Docker Compose | `deploy/docker-compose.yml`, checked by CI |
