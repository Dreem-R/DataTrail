# DataTrail

**DPDP data discovery and lineage.** DataTrail answers the first question in any DPDP Act 2023 programme: *where is our personal data, and where does it go?* It scans application code, databases and logs, joins the results into one data map, and checks that map against a DPDP rule pack.

The scanner runs inside your network. Only metadata leaves it: element types, locations, counts and salted hashes. Raw personal data never does.

> Status: **Sprint 0 (Week 0).** The detectors, the PostgreSQL scanner, the Express code scanner, the platform `/health` API and the synthetic evaluation data are merged. See [ROADMAP.md](ROADMAP.md) for the plan.

## Objectives

1. Find personal data (Aadhaar, PAN, GSTIN, mobile numbers, email, card numbers and more) in PostgreSQL databases, Express/TypeScript code and logs.
2. Trace where each data element flows: from an HTTP request field, through the code, into a table column, a log line or an outbound call.
3. Join the scan results into one data map and check it against a DPDP Act 2023 / DPDP Rules 2025 rule pack.
4. Keep personal data inside the scanned network: findings carry metadata only, never raw values.
5. Measure accuracy against synthetic data with a known answer key, so every claim in the report has a number behind it.

## Technologies used

| Area | Technologies |
|---|---|
| Language and packaging | Python 3.12, Hatchling, `pyproject.toml` extras per module |
| Data contract | Pydantic v2 `Finding` model, JSON Schema |
| Database scanning | PostgreSQL 16, psycopg 3, datasketch (MinHash) |
| Code scanning | tree-sitter with the JavaScript and TypeScript grammars |
| Platform | FastAPI, Uvicorn, Redis, RQ |
| Evaluation data | Faker (`en_IN`), synthetic Aadhaar/PAN/GSTIN generators |
| Dashboard (planned) | React (Vite), Cytoscape.js |
| Quality | pytest, pytest-cov, ruff, pre-commit |
| DevOps | Git, GitHub (branches, Pull Requests, CODEOWNERS), GitHub Actions CI, Docker Compose, Jira (Scrum board and sprints) |

## Team and contributions

| Member | Register No. | Role | Contributions so far |
|---|---|---|---|
| Ruchak Khatri | 2341549 | Detection and data stores | Detector plug-in interface; checksum validators (Aadhaar Verhoeff, PAN, GSTIN, Luhn); format validators; Hinglish column-name dictionary and `datatrail detect` CLI; read-only PostgreSQL scanner (`datatrail scan-db`); DPDP Rules 2025 parameters |
| Thomas Dennis | 2341570 | Code analysis | tree-sitter parsing of JavaScript/TypeScript repositories; detection of `req.body` and `req.query` reads in Express handlers; `datatrail scan-code` CLI with `code_field` findings; scan-code documentation and real-repo results |
| S Dhanvanth Narayanan | 2341656 | Platform | FastAPI app with the `/health` endpoint; `datatrail serve` command; Docker Compose stack for PostgreSQL, Redis and the API; GitHub Actions CI for every module |
| Parthiv Bhandary | 2341660 | Product and evaluation | Synthetic fintech seed database; `ground_truth.json` answer key; shortlist of open-source Express + Prisma apps; Jira project and sprint planning |

Work is planned in Jira (project **SCRUM**, one epic per module) and every change reaches `main` through a reviewed Pull Request.

## Layout

| Path | What | Owner |
|---|---|---|
| `src/datatrail/common/` | Shared contract: `Element` names, `Finding` model | All four |
| `src/datatrail/detectors/` | Validators (Verhoeff, Luhn, PAN, GSTIN...), column dictionary, NER | Ruchak |
| `src/datatrail/scanner/db/` | PostgreSQL/MySQL read-only scanner, sampling, MinHash | Ruchak |
| `src/datatrail/scanner/logs/` | Log and file scanner | Ruchak |
| `src/datatrail/scanner/code/` | tree-sitter frontends, taint engine, Prisma resolver | Thomas |
| `src/datatrail/platform/` | FastAPI, RQ workers, lineage graph, rule engine | Dhanvant |
| `rules/` | DPDP rule pack (YAML) and prescribed parameters | Dhanvant |
| `deploy/` | Docker Compose, Dockerfiles | Dhanvant |
| `dashboard/` | React (Vite) + Cytoscape.js data map | Parthiv |
| `eval/` | Synthetic data, ground-truth labels, benchmarks | Parthiv |
| `schemas/` | JSON Schema generated from the `Finding` model | All four |
| `docs/adr/` | Architecture decision records | All four |

## Quick start

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
datatrail --help
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR.

## Legal basis

The rule pack cites the Digital Personal Data Protection Act, 2023 (No. 22 of 2023) and the DPDP Rules, 2025. DataTrail helps teams find and map personal data. It is not legal advice.
