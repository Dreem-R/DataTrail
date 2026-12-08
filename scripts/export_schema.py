"""Regenerate schemas/finding.schema.json from the pydantic models.

Run after changing src/datatrail/common/finding.py:
    python scripts/export_schema.py

It also records the schema's SHA-256 for the current SCHEMA_VERSION in
schemas/finding.schema.lock.json. A released version is never rewritten: if
the models changed but SCHEMA_VERSION did not, the script stops and asks for a
bump. CI fails if the committed schema or lock is out of date (tests/test_contract.py).
See schemas/README.md for the rules.
"""

import hashlib
import json
import sys
from pathlib import Path

from datatrail.common.finding import SCHEMA_VERSION, Finding

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
OUT = SCHEMAS / "finding.schema.json"
LOCK = SCHEMAS / "finding.schema.lock.json"


def render() -> str:
    return json.dumps(Finding.model_json_schema(), indent=2, sort_keys=True) + "\n"


def fingerprint(text: str | None = None) -> str:
    return hashlib.sha256((text if text is not None else render()).encode("utf-8")).hexdigest()


def read_lock() -> dict[str, str]:
    return json.loads(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else {}


def render_lock(lock: dict[str, str]) -> str:
    return json.dumps(lock, indent=2, sort_keys=True) + "\n"


def main() -> int:
    lock = read_lock()
    current = fingerprint()
    released = lock.get(SCHEMA_VERSION)
    if released is not None and released != current:
        print(
            f"The Finding models changed, but SCHEMA_VERSION is still {SCHEMA_VERSION}, "
            "which is already released with a different schema.\n"
            "Bump SCHEMA_VERSION in src/datatrail/common/finding.py (see schemas/README.md) "
            "and run this script again.",
            file=sys.stderr,
        )
        return 1
    lock[SCHEMA_VERSION] = current
    OUT.write_text(render(), encoding="utf-8", newline="\n")
    LOCK.write_text(render_lock(lock), encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name} and {LOCK.name} for schema {SCHEMA_VERSION}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
