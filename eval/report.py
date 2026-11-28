"""Report on a seeded demo database: what is in it, and do the validators agree?

    python eval/report.py                 # uses $DATABASE_URL or the seed.py default
    python eval/report.py --sample 1000

`seed.py` runs this automatically at the end. Output is Markdown, printed and
saved to eval/out/report.md (gitignored).

Sections:
1. Rows per table.
2. Columns per element, from ground_truth.json (the answer key).
3. Cross-check against `datatrail.detectors`: for each column, the share of
   sampled values the value detectors accept as its true element (should be
   100%), and the share of look-alike values they wrongly accept (the false
   positives the scanner must suppress with context). Also whether the column
   dictionary's name hint agrees with the label.

The generators in synth_ids.py are written independently of the detectors, so
a valid-column pass rate below 100% means one side has a bug.
"""

from __future__ import annotations

import argparse
import json
import os
from collections import defaultdict
from datetime import datetime
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parent
GROUND_TRUTH_PATH = EVAL_DIR / "ground_truth.json"
OUT_DIR = EVAL_DIR / "out"
DEFAULT_DSN = "postgresql://postgres@localhost:5432/demo_fintech"


def _pct(n: int, d: int) -> str:
    return f"{100 * n / d:.1f}%" if d else "—"


def _md_table(headers: list[str], rows: list[list[str]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return out


def columns_per_element(gt: dict) -> list[str]:
    by_element: dict[str, list[str]] = defaultdict(list)
    embedded: dict[str, list[str]] = defaultdict(list)
    look_alikes: list[str] = []
    none: list[str] = []
    for c in gt["columns"]:
        ref = f"{c['table']}.{c['column']}"
        if c["kind"] == "pii":
            for e in c["elements"]:
                by_element[e].append(ref)
        elif c["kind"] == "free_text":
            for e in c["elements"]:
                embedded[e].append(ref)
        elif c["kind"] == "look_alike":
            look_alikes.append(f"{ref} (looks like {', '.join(c['look_alike_of'])})")
        else:
            none.append(ref)

    elements = sorted(set(by_element) | set(embedded), key=lambda e: (-len(by_element[e]), e))
    rows = [
        [
            f"`{e}`",
            str(len(by_element[e])),
            ", ".join(by_element[e]) or "—",
            ", ".join(embedded[e]) or "",
        ]
        for e in elements
    ]
    pii_cols = sum(1 for c in gt["columns"] if c["kind"] == "pii")
    lines = [
        "## Columns per data type",
        "",
        f"{len(gt['columns'])} columns in {len({c['table'] for c in gt['columns']})} tables: "
        f"**{pii_cols} hold personal data**, "
        f"{sum(1 for c in gt['columns'] if c['kind'] == 'free_text')} free-text column(s) "
        f"embed it, {len(look_alikes)} are look-alikes (hard negatives), "
        f"{len(none)} hold none.",
        "",
        *_md_table(["Element", "Columns", "Where", "Also embedded in free text"], rows),
        "",
        "**Look-alikes (flagging these is a false positive):** " + "; ".join(look_alikes),
        "",
    ]
    return lines


def cross_check(conn, gt: dict, sample: int) -> list[str]:
    try:
        from datatrail.detectors import REGISTRY, match_value, name_hints
    except ImportError:
        return ["## Validator cross-check", "", "_Skipped: `datatrail` is not installed "
                "(run `pip install -e .`)._", ""]  # fmt: skip
    from psycopg import sql

    has_detector = {d.element.value for d in REGISTRY}
    inet_cols = {
        (t, c)
        for t, c in conn.execute(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema = %s AND data_type = 'inet'",
            (gt["schema"],),
        )
    }

    rows, problems = [], []
    checks = agree = 0
    for c in gt["columns"]:
        if c["kind"] == "none" or c["kind"] == "free_text":
            continue
        table, column = c["table"], c["column"]
        # inet::text appends a netmask ("1.2.3.4/32"); host() gives the bare address.
        expr = (
            sql.SQL("host({})") if (table, column) in inet_cols else sql.SQL("{}::text")
        ).format(sql.Identifier(column))
        q = sql.SQL("SELECT {} FROM {} WHERE {} IS NOT NULL ORDER BY id LIMIT {}").format(
            expr, sql.Identifier(table), sql.Identifier(column), sql.Literal(sample)
        )
        values = [r[0] for r in conn.execute(q)]
        hits: dict[str, int] = defaultdict(int)
        for v in values:
            for e in {m.element.value for m in match_value(v)}:
                hits[e] += 1

        hints = [e.value for e in name_hints(column)]
        truth = c["elements"]
        if truth:
            hint = "✓" if set(truth) & set(hints) else "miss"
        else:
            hint = f"false hint: {', '.join(hints)}" if hints else "✓ (none)"

        ref = f"`{table}.{column}`"
        if c["kind"] == "pii":
            e = truth[0]
            if e in has_detector:
                checks += 1
                ok = hits[e] == len(values)
                agree += ok
                result = _pct(hits[e], len(values)) + ("" if ok else " ⚠")
                if not ok:
                    problems.append(f"{ref}: only {hits[e]}/{len(values)} values pass `{e}`")
            else:
                result = "no value detector (name/NER only)"
            rows.append([ref, f"`{e}`", str(len(values)), result, "", hint])
        else:  # look-alike
            fp = ", ".join(f"`{e}` {_pct(hits[e], len(values))}" for e in c["look_alike_of"])
            rows.append([ref, "none", str(len(values)), "", fp, hint])

    lines = [
        "## Validator cross-check",
        "",
        f"Up to {sample} non-NULL values per column, run through `datatrail.detectors`.",
        "**Valid** should be 100%: these values were generated to pass. "
        "**Look-alike passes** are expected and are what column context must suppress.",
        "",
        *_md_table(["Column", "Truth", "Sampled", "Valid", "Look-alike passes", "Name hint"], rows),
        "",
        f"Generators and validators agree on **{agree}/{checks}** checked columns.",
    ]
    if problems:
        lines += ["", "Disagreements (a bug in `synth_ids.py` or in the detectors):", ""]
        lines += [f"- {p}" for p in problems]
    lines.append("")
    return lines


def build_report(
    conn, gt: dict, sample: int, row_counts: dict | None = None, seed_value: int | None = None
) -> str:
    from psycopg import sql

    if row_counts is None:
        count = sql.SQL("SELECT count(*) FROM {}")
        row_counts = {
            t: conn.execute(count.format(sql.Identifier(t))).fetchone()[0]
            for t in dict.fromkeys(c["table"] for c in gt["columns"])
        }
    seed_note = f", seed {seed_value}" if seed_value is not None else ""
    lines = [
        f"# Seed report: `{conn.info.dbname}`",
        "",
        f"Generated {datetime.now():%Y-%m-%d %H:%M}{seed_note}. Ground truth v{gt['version']}.",
        "",
        "## Rows per table",
        "",
        *_md_table(["Table", "Rows"], [[f"`{t}`", f"{n:,}"] for t, n in row_counts.items()]),
        "",
        *columns_per_element(gt),
        *cross_check(conn, gt, sample),
    ]
    return "\n".join(lines)


def run(dsn: str, sample: int = 500, row_counts: dict | None = None,
        seed_value: int | None = None) -> str:  # fmt: skip
    import psycopg

    gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    with psycopg.connect(dsn) as conn:
        text = build_report(conn, gt, sample, row_counts, seed_value)
    OUT_DIR.mkdir(exist_ok=True)
    (OUT_DIR / "report.md").write_text(text + "\n", encoding="utf-8")
    print()
    print(text)
    print("\nsaved eval/out/report.md")
    return text


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Report on the seeded demo_fintech database.")
    p.add_argument("--dsn", default=os.environ.get("DATABASE_URL", DEFAULT_DSN))
    p.add_argument("--sample", type=int, default=500)
    args = p.parse_args(argv)
    run(args.dsn, args.sample)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
