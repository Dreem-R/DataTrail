# DataTrail

**DPDP data discovery and lineage.** DataTrail answers the first question in any DPDP Act 2023 programme: *where is our personal data, and where does it go?* It scans application code, databases and logs, joins the results into one data map, and checks that map against a DPDP rule pack.

The scanner runs inside your network. Only metadata leaves it: element types, locations, counts and salted hashes. Raw personal data never does.

> Status: **Week 0, repository skeleton.** See [ROADMAP.md](ROADMAP.md) for the plan.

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
