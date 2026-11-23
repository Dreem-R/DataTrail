## What this changes

<!-- One or two sentences. Link the issue: Closes #<number> -->

## Module

- [ ] detectors / scanner.db / scanner.logs (Ruchak)
- [ ] scanner.code (Thomas)
- [ ] platform / deploy (Dhanvant)
- [ ] dashboard / eval (Parthiv)
- [ ] shared contract (`src/datatrail/common`, `schemas/`): needs review from all four

## How I tested it

<!-- Commands you ran, test cases added, sample output. -->

## Checklist

- [ ] `ruff check .`, `ruff format --check .` and `pytest` pass locally
- [ ] New logic has tests, including tricky look-alike cases where relevant
- [ ] No real personal data in code, fixtures, logs or screenshots (synthetic data only)
- [ ] If the contract changed: `SCHEMA_VERSION` bumped and `python scripts/export_schema.py` run
