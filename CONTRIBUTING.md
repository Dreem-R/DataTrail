# Contributing

## Setup (Windows PowerShell)

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pre-commit install
pytest
```

On macOS/Linux, use `python3 -m venv .venv` and `source .venv/bin/activate`.

Install your module's extra as well, e.g. `pip install -e ".[dev,code]"`. The extras are `code`, `db`, `nlp`, `platform` and `eval`.

## Workflow

1. Pick or create an issue on the Jira board (project **SCRUM**), assign it to yourself and move it to **In Progress**.
2. Branch from `main` and start the branch name with the issue key: `SCRUM-<n>-<short-description>`, e.g. `SCRUM-10-verhoeff-validator`.
3. Commit with your own GitHub account and email. Start every message with the issue key and keep it short and imperative: `SCRUM-10: add Verhoeff validator`.
4. Open a PR whose title starts with the issue key and move the issue to **In Review**. At least **one other person** reviews it.
5. Squash-merge once CI passes. Nobody pushes directly to `main`.

## Rules

- **No real personal data, ever.** Fixtures, tests, screenshots and logs use synthetic data from `eval/` only.
- **Findings carry metadata only.** The `Finding` model forbids extra fields, so don't work around it.
- **The contract is shared.** Changes to `src/datatrail/common/` or `schemas/` need review from all four, a `SCHEMA_VERSION` bump and `python scripts/export_schema.py`. The rules and what CI checks are in [schemas/README.md](schemas/README.md).
- **Tests come with the code.** Detectors and rules need tests that include tricky look-alike cases (for example, order IDs that pass an Aadhaar check).
- **Record decisions.** For anything design-level, add a short ADR in `docs/adr/`. These become report chapters.
