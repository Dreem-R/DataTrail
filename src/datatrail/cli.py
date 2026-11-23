"""`datatrail` command-line entry point.

Each owner replaces their stub with a real implementation.
"""

import argparse
import json
import sys

from datatrail import __version__

STUBS = {
    "scan-db": "Scan a PostgreSQL/MySQL database (Ruchak, scanner.db)",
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


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "detect":
        return _detect(args)
    print(f"`{args.command}` is not implemented yet: {STUBS[args.command]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
