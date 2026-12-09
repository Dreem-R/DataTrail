# The Finding contract

`finding.schema.json` is the JSON Schema of the Finding that every scanner sends to the platform. It is generated from the pydantic models in `src/datatrail/common/finding.py`, which are the source of truth. Owner: **Dhanvant** (platform). Changes need review from all four module owners.

## The rule

**Any change to the contract bumps `SCHEMA_VERSION` and regenerates the schema in the same PR.** A version, once merged, always means the same schema.

1. Change the models in `src/datatrail/common/finding.py` (or `elements.py`).
2. Bump `SCHEMA_VERSION` in the same file:

   | Change | Bump | Example |
   |---|---|---|
   | Field description, example or docs only, no shape change | patch | 0.1.0 → 0.1.1 |
   | New optional field, new element, new location kind, new sink type | minor | 0.1.0 → 0.2.0 |
   | Field removed or renamed, optional field made required, type narrowed | major (minor while we are below 1.0) | 0.1.0 → 0.2.0 |

3. Run `python scripts/export_schema.py`. It rewrites `finding.schema.json` and adds the new version's SHA-256 to `finding.schema.lock.json`.
4. Commit all three files and request review from all four owners (CODEOWNERS already asks everyone).

## What enforces it

`tests/test_contract.py` runs in CI on every pull request. It fails when:

- `finding.schema.json` differs from what the models generate: run the script.
- the models changed but `SCHEMA_VERSION` did not. The lock still holds the old hash for that version, and the script refuses to overwrite a released version.
- `SCHEMA_VERSION` was bumped but the script was not run, so the lock has no entry for it.

Every Finding carries `schema_version`, so the platform can tell which contract a scanner used.
