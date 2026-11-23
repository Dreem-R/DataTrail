"""`datatrail` command-line entry point.

Each owner replaces their stub with a real implementation.
"""

import argparse
import sys

from datatrail import __version__

STUBS = {
    "detect": "Classify a single value (Dev 2, detectors)",
    "scan-db": "Scan a PostgreSQL/MySQL database (Dev 2, scanner.db)",
    "scan-code": "Scan an Express/TypeScript repository (Dev 1, scanner.code)",
    "scan-logs": "Scan log files (Dev 2, scanner.logs)",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="datatrail", description="DPDP data discovery")
    parser.add_argument("--version", action="version", version=f"datatrail {__version__}")
    sub = parser.add_subparsers(dest="command")
    for name, help_text in STUBS.items():
        sub.add_parser(name, help=help_text)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    print(f"`{args.command}` is not implemented yet: {STUBS[args.command]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
