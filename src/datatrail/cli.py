"""`datatrail` command-line entry point.

Each owner replaces their stub with a real implementation.
"""

import argparse
import json
import os
import sys
from pathlib import Path

from datatrail import __version__

STUBS = {
    "scan-code": "Scan an Express/TypeScript repository (Thomas, scanner.code)",
    "scan-logs": "Scan log files (Ruchak, scanner.logs)",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="datatrail", description="DPDP data discovery")
    parser.add_argument("--version", action="version", version=f"datatrail {__version__}")
    sub = parser.add_subparsers(dest="command")

    detect = sub.add_parser("detect", help="Classify one value and/or column name (Ruchak)")
    detect.add_argument("value", nargs="?", help="value to classify, e.g. '2345 6789 0124'")
    detect.add_argument("-c", "--column", help="column or field name, e.g. aadhaar_no")
    detect.add_argument("--json", action="store_true", help="print JSON instead of text")

    scan_db = sub.add_parser(
        "scan-db",
        help="Scan a PostgreSQL database for personal data (Ruchak)",
        description=(
            "Sample every table read-only and print metadata-only findings as JSON. "
            "Sampled values never leave memory."
        ),
    )
    scan_db.add_argument(
        "--dsn",
        default=os.environ.get("DATATRAIL_DSN"),
        help="connection string; prefer the DATATRAIL_DSN environment variable so the "
        "password stays out of shell history",
    )
    scan_db.add_argument("--schema", action="append", help="only scan this schema (repeatable)")
    scan_db.add_argument(
        "--sample-size", type=int, default=500, help="rows per table (default 500)"
    )
    scan_db.add_argument(
        "--min-confidence", type=float, default=0.3, help="drop findings below this (default 0.3)"
    )
    scan_db.add_argument("--out", type=Path, help="write findings JSON here instead of stdout")
    scan_db.add_argument(
        "--statement-timeout-ms", type=int, default=30_000, help="per-query limit (default 30000)"
    )

    for name, help_text in STUBS.items():
        sub.add_parser(name, help=help_text)
    return parser


def _detect(args: argparse.Namespace) -> int:
    from datatrail.detectors import classify

    if not args.value and not args.column:
        print("give a value, a --column name, or both", file=sys.stderr)
        return 2

    results = classify(args.value, column_name=args.column)
    if args.json:
        rows = [
            {
                "element": r.element.value,
                "confidence": r.confidence,
                "detector": r.detector,
                "strength": r.strength.name if r.strength else None,
                "name_hint": r.name_hint,
            }
            for r in results
        ]
        print(json.dumps(rows, indent=2))
        return 0 if results else 1

    if not results:
        print("no personal data detected")
        return 1
    for r in results:
        how = f"{r.detector} ({r.strength.name})" if r.detector else "column name only"
        hint = ", column name agrees" if r.name_hint and r.detector else ""
        print(f"{r.element.value:<13} {r.confidence:.2f}  {how}{hint}")
    return 0


def _scan_db(args: argparse.Namespace) -> int:
    if not args.dsn:
        print("no database given: set DATATRAIL_DSN or pass --dsn", file=sys.stderr)
        return 2
    if args.sample_size <= 0 or not 0.0 <= args.min_confidence <= 1.0:
        print("--sample-size must be > 0 and --min-confidence between 0 and 1", file=sys.stderr)
        return 2

    try:
        import psycopg
    except ImportError:
        print('scan-db needs the db extra: pip install -e ".[db]"', file=sys.stderr)
        return 2
    from datatrail.scanner.db import PostgresSource, scan

    try:
        source = PostgresSource(args.dsn, statement_timeout_ms=args.statement_timeout_ms)
    except psycopg.OperationalError as exc:
        print(f"could not connect: {exc}".strip(), file=sys.stderr)
        return 2

    with source:
        report = scan(
            source,
            schemas=args.schema,
            sample_size=args.sample_size,
            min_confidence=args.min_confidence,
            on_table=lambda t: print(f"scanning {t.qualified_name}", file=sys.stderr),
        )

    payload = json.dumps([f.model_dump(mode="json") for f in report.findings], indent=2)
    if args.out:
        args.out.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)

    print(
        f"\n{report.database}: {report.tables_scanned} tables, {report.columns_scanned} columns, "
        f"{len(report.findings)} findings (scan {report.scan_id})",
        file=sys.stderr,
    )
    for f in report.findings:
        loc = f.location
        print(
            f"  {loc.schema_name}.{loc.table}.{loc.column:<24} {f.element.value:<13} "
            f"{f.confidence:.2f}  {f.evidence.matches}/{f.evidence.sampled_rows}",
            file=sys.stderr,
        )
    for table, error in report.errors.items():
        print(f"  ! {table}: {error}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "detect":
        return _detect(args)
    if args.command == "scan-db":
        return _scan_db(args)
    print(f"`{args.command}` is not implemented yet: {STUBS[args.command]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
