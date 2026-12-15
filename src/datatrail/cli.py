"""`datatrail` command-line entry point.

Each owner replaces their stub with a real implementation.
"""

import argparse
import json
import os
import sys
from pathlib import Path

from datatrail import __version__

# Request properties scan-code can track; kept here so --help works without the code extra.
KNOWN_SOURCES = ("body", "cookies", "headers", "params", "query")
DEFAULT_SOURCES = ("body", "params", "query")

STUBS = {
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

    scan_code = sub.add_parser(
        "scan-code",
        help="List request fields, sinks and the flows between them in an Express app (Thomas)",
        description=(
            "Parse every JavaScript/TypeScript file under PATH with tree-sitter and print each "
            "req.body.* / req.query.* / req.params.* read with the element its name points at, "
            "each sink (Prisma write, logger call, outbound HTTP call) and the fields that reach "
            "it. Only locations and field names are reported, never values."
        ),
    )
    scan_code.add_argument("path", type=Path, help="repository, folder or single file to scan")
    scan_code.add_argument(
        "--source",
        action="append",
        choices=sorted(KNOWN_SOURCES),
        help="request property to track (repeatable; default: body, query and params)",
    )
    scan_code.add_argument(
        "--pii-only", action="store_true", help="only show fields whose name points at an element"
    )
    scan_code.add_argument(
        "--json",
        action="store_true",
        help="print code_field and code_sink Findings as JSON instead of text",
    )
    scan_code.add_argument("--out", type=Path, help="write the JSON findings here")

    prisma_map = sub.add_parser(
        "prisma-map",
        help="Map Prisma model fields to database tables and columns (Thomas)",
        description=(
            "Read every .prisma file under PATH (a schema.prisma or a prisma/schema/ folder) "
            "and print model.field -> table.column, honouring @map, @@map and @@schema."
        ),
    )
    prisma_map.add_argument("path", type=Path, help="repository, folder or .prisma file")
    prisma_map.add_argument("--json", action="store_true", help="print the map as JSON")

    serve = sub.add_parser(
        "serve",
        help="Run the platform API (Dhanvant)",
        description=(
            "Start the FastAPI service. GET /health reports PostgreSQL and Redis status, read "
            "from DATATRAIL_DATABASE_URL and DATATRAIL_REDIS_URL."
        ),
    )
    serve.add_argument("--host", default="127.0.0.1", help="interface to bind (default 127.0.0.1)")
    serve.add_argument("--port", type=int, default=8000, help="port to listen on (default 8000)")
    serve.add_argument("--reload", action="store_true", help="restart on code changes (dev only)")

    migrate = sub.add_parser(
        "migrate",
        help="Create or update the platform database tables (Dhanvant)",
        description=(
            "Apply pending migrations (scans, findings, lineage nodes and edges) to the "
            "platform PostgreSQL. Safe to run more than once."
        ),
    )
    migrate.add_argument(
        "--database-url",
        default=os.environ.get("DATATRAIL_DATABASE_URL"),
        help="PostgreSQL URL (default: $DATATRAIL_DATABASE_URL)",
    )

    audit = sub.add_parser(
        "audit",
        help="Audit a Supabase or Firebase app: attack a copy of its database, map it to DPDP",
        description=(
            "Rebuild the app's database in an in-memory sandbox with made-up people, try to "
            "read it as a stranger, follow personal data through the code, and list the DPDP "
            "duties at risk. The app is never run and no live system is contacted."
        ),
    )
    audit.add_argument("path", type=Path, help="the app's folder")
    audit.add_argument("--json", action="store_true", help="print the full report as JSON")
    audit.add_argument("--fix", type=Path, help="write the fix files here and prove they work")

    ui = sub.add_parser("audit-ui", help="Open the audit as a web app on this computer")
    ui.add_argument("--port", type=int, default=8400, help="port to listen on (default 8400)")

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


def _scan_code(args: argparse.Namespace) -> int:
    from uuid import uuid4

    from datatrail.scanner.code import element_hints, scan_paths, sink_findings, to_findings
    from datatrail.scanner.code.parser import MissingGrammarError

    if not args.path.exists():
        print(f"no such file or folder: {args.path}", file=sys.stderr)
        return 2
    sources = set(args.source) if args.source else set(DEFAULT_SOURCES)
    try:
        report = scan_paths(args.path, sources)
    except MissingGrammarError as exc:
        print(exc, file=sys.stderr)
        return 2

    fields, sinks, flows = report.fields, report.sinks, report.flows
    if args.pii_only:
        fields = [f for f in fields if element_hints(f)]
        flows = [fl for fl in flows if element_hints(fl.field)]
        sinks = sorted({fl.sink for fl in flows})

    if args.json or args.out:
        scan_id = uuid4()
        findings = to_findings(fields, scan_id) + sink_findings(flows, scan_id)
        payload = json.dumps([f.model_dump(mode="json") for f in findings], indent=2)
        if args.out:
            args.out.write_text(payload + "\n", encoding="utf-8")
        else:
            print(payload)
    else:
        from datatrail.scanner.code.prisma import load_schema

        schema = load_schema(args.path) if any(s.model for s in sinks) else None
        reaching: dict = {}
        for fl in flows:
            reaching.setdefault(fl.sink, []).append(fl)
        for file in sorted({f.file for f in fields} | {s.file for s in sinks}):
            print(f"\n{file}")
            for f in (f for f in fields if f.file == file):
                hints = ", ".join(e.value for e in element_hints(f)) or "-"
                route = f.route or "(controller)"
                print(f"  {f.line:>4}:{f.column:<3} {route:<28} {f.symbol:<40} {hints}")
            for s in (s for s in sinks if s.file == file):
                target = f"model {s.model}" if s.model else (f"host {s.host}" if s.host else "")
                table = schema.table_for(s.model) if schema and s.model else None
                if table:
                    target += f" -> table {table}"
                line = f"  {s.line:>4}:{s.column:<3} -> {s.sink_type.value:<9} {s.symbol} {target}"
                print(line.rstrip())
                for fl in reaching.get(s, []):
                    name = fl.field.field or "(whole object)"
                    via = f" as {fl.via}" if fl.via and fl.via != fl.field.leaf else ""
                    hints = ", ".join(e.value for e in element_hints(fl.field)) or "-"
                    print(f"{'':16}<- req.{fl.field.source}: {name}{via}  {hints}")

    pii = sum(1 for f in report.fields if element_hints(f))
    pii_flows = sum(1 for fl in report.flows if element_hints(fl.field))
    print(
        f"\n{report.files_scanned} files, {len(report.fields)} request-field reads, "
        f"{pii} look like personal data; {len(report.sinks)} sinks, "
        f"{len(report.flows)} field-to-sink flows ({pii_flows} carry personal data)",
        file=sys.stderr,
    )
    for file, error in report.errors.items():
        print(f"  ! {file}: {error}", file=sys.stderr)
    return 0


def _prisma_map(args: argparse.Namespace) -> int:
    from dataclasses import asdict

    from datatrail.scanner.code.prisma import load_schema

    if not args.path.exists():
        print(f"no such file or folder: {args.path}", file=sys.stderr)
        return 2
    schema = load_schema(args.path)
    if not schema.files:
        print(f"no .prisma files under {args.path}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps([asdict(f) for f in schema.fields], indent=2))
    else:
        width = max((len(f.model) + len(f.field) + 1 for f in schema.fields), default=0)
        current = None
        for f in schema.fields:
            if f.file != current:
                current = f.file
                print(f"\n{f.file}")
            table = f"{f.schema}.{f.table}" if f.schema else f.table
            print(f"  {f.model + '.' + f.field:<{width}}  -> {table}.{f.column}")
    print(
        f"\n{len(schema.files)} schema files, {len(schema.tables)} models, "
        f"{len(schema.fields)} columns",
        file=sys.stderr,
    )
    for file, error in schema.errors.items():
        print(f"  ! {file}: {error}", file=sys.stderr)
    return 0


def _serve(args: argparse.Namespace) -> int:
    if not 0 < args.port < 65536:
        print("--port must be between 1 and 65535", file=sys.stderr)
        return 2
    try:
        import uvicorn
    except ImportError:
        print('serve needs the platform extra: pip install -e ".[platform]"', file=sys.stderr)
        return 2
    uvicorn.run("datatrail.platform.api:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def _audit(args: argparse.Namespace) -> int:
    from datatrail.audit.engine import Audit

    if not args.path.is_dir():
        print(f"no such folder: {args.path}", file=sys.stderr)
        return 2
    job = Audit(args.path, emit=lambda stage, text: print(f"  {text}", file=sys.stderr))
    report = job.run()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for i in report["issues"]:
            place = f"  ({i['where'][0]['file']}:{i['where'][0]['line']})" if i["where"] else ""
            print(f"{i['severity'].upper():<9} {i['title'].replace('`', '')}{place}")
            print(f"{'':9} DPDP {i['duty']['cite']}")
        for line in report["limits"]:
            print(f"NOTE      {line.replace('`', '')}")
    if args.fix and report["fixable"]:
        proof = job.prove_fix()
        for f in proof["files"]:
            target = args.fix / f["name"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f["text"], encoding="utf-8")
            print(f"wrote {target}", file=sys.stderr)
        print(f"{proof['closed']} of {len(proof['results'])} holes closed", file=sys.stderr)
    return 1 if report["counts"]["critical"] else 0


def _audit_ui(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from datatrail.audit.web import app
    except ImportError:
        print('audit-ui needs extras: pip install -e ".[code,platform]"', file=sys.stderr)
        return 2
    print(f"DataTrail Audit: http://127.0.0.1:{args.port}")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
    return 0


def _migrate(args: argparse.Namespace) -> int:
    if not args.database_url:
        print("set --database-url or DATATRAIL_DATABASE_URL", file=sys.stderr)
        return 2
    try:
        from datatrail.platform.db import applied, connect, migrate
    except ImportError:
        print('migrate needs the db extra: pip install -e ".[db]"', file=sys.stderr)
        return 2
    try:
        with connect(args.database_url) as conn:
            done = migrate(conn)
            current = applied(conn)
    except Exception as exc:  # never echo the URL: it may hold a password
        print(f"migration failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    if done:
        print(f"applied {', '.join(done)}")
    print(f"database is at migration {current[-1] if current else 'none'}")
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
    if args.command == "scan-code":
        return _scan_code(args)
    if args.command == "prisma-map":
        return _prisma_map(args)
    if args.command == "serve":
        return _serve(args)
    if args.command == "migrate":
        return _migrate(args)
    if args.command == "audit":
        return _audit(args)
    if args.command == "audit-ui":
        return _audit_ui(args)
    print(f"`{args.command}` is not implemented yet: {STUBS[args.command]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
