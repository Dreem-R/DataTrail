# Scanning a database

`datatrail scan-db` samples every table in a PostgreSQL database and reports which columns hold personal data. Only metadata comes out: column locations, element types, confidence and match counts. Sampled values stay in memory and are never written, logged or printed.

## 1. Create a read-only role (recommended)

Run this as an admin on the database you want to scan. Replace the password and database name.

```sql
CREATE ROLE datatrail_scanner LOGIN PASSWORD 'change-me';
GRANT CONNECT ON DATABASE app TO datatrail_scanner;
GRANT USAGE ON SCHEMA public TO datatrail_scanner;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO datatrail_scanner;
ALTER ROLE datatrail_scanner SET default_transaction_read_only = on;
```

On PostgreSQL 14+ you can use `GRANT pg_read_all_data TO datatrail_scanner;` instead of the per-schema grants.

The scanner also opens every session read-only and with a 30-second statement timeout. Those are a safety net; the role is the real guarantee.

## 2. Run the scan

Keep the password out of your shell history by using an environment variable:

```powershell
$env:DATATRAIL_DSN = "postgresql://datatrail_scanner:change-me@localhost:5432/app"
datatrail scan-db --out findings.json
```

| Option | Default | Meaning |
|---|---|---|
| `--schema NAME` | all non-system schemas | Scan only this schema. Repeat for more. |
| `--sample-size N` | 500 | Rows sampled per table |
| `--min-confidence X` | 0.3 | Hide findings below this confidence |
| `--out FILE` | stdout | Where to write the findings JSON |
| `--statement-timeout-ms N` | 30000 | Per-query time limit |

The findings JSON is a list of `Finding` objects (see `schemas/finding.schema.json`). A summary goes to stderr.

## How sampling works

| Table size (Postgres estimate) | Method | Why |
|---|---|---|
| No statistics yet | `LIMIT n` | Cheap. Biased to early rows, but never scans the whole table |
| Up to 10 × n rows | `ORDER BY random() LIMIT n` | Small enough to pick truly random rows |
| Larger | `TABLESAMPLE SYSTEM` at 3 × n rows' worth, then `LIMIT n` | Reads only a few pages |
| SYSTEM came back short | `TABLESAMPLE BERNOULLI` | Row-level, less clustered |
| BERNOULLI under half | `LIMIT n` | Statistics are stale. Something beats nothing |

With 500 rows, a column where only 1% of rows hold personal data is missed with probability (1 − 0.01)^500 ≈ 0.66%.

## How a column is scored

Each sampled value gets a confidence from the detectors: STRONG, MEDIUM or WEAK, raised when the column name agrees. The column's confidence for an element is the average over its non-empty values, so it is roughly per-value confidence × pass rate. A column whose name points at an element never drops below 0.5, so hashed or encrypted `aadhaar_no` columns are still reported.

Scanned column types: text, varchar, char, citext, integer, bigint, numeric, date, inet. JSON columns are not scanned yet.
