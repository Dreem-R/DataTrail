"""Regenerate schemas/finding.schema.json from the pydantic models.

Run after changing src/datatrail/common/finding.py:
    python scripts/export_schema.py
CI fails if the committed schema is out of date.
"""

import json
from pathlib import Path

from datatrail.common.finding import Finding

OUT = Path(__file__).resolve().parents[1] / "schemas" / "finding.schema.json"


def render() -> str:
    return json.dumps(Finding.model_json_schema(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    OUT.write_text(render(), encoding="utf-8", newline="\n")
    print(f"wrote {OUT}")
