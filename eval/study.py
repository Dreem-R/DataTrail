"""Measure DataTrail Audit on a random sample of public Supabase and Firebase apps.

    python eval/study.py fetch  --list repos.txt --n 100 --dir D:/tmp/study
    python eval/study.py run    --dir D:/tmp/study
    python eval/study.py report --dir D:/tmp/study --out eval/study_results.json

Ethics: only public source code is read. No app is run, no live project is contacted, no
key is tried, and the published results are totals. Repository names stay in the working
folder (never commit it), because some of these apps may have real users.
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEED = 2023


def fetch(args) -> None:
    names = sorted({n.strip() for n in args.list.read_text().split() if "/" in n})
    random.Random(SEED).shuffle(names)
    args.dir.mkdir(parents=True, exist_ok=True)

    def clone(name: str) -> bool:
        target = args.dir / name.replace("/", "__")
        if target.exists():
            return True
        done = subprocess.run(
            ["git", "-c", "core.longpaths=true", "clone", "-q", "--depth", "1",
             "--filter=blob:limit=400k", f"https://github.com/{name}.git", str(target)],
            capture_output=True, timeout=240, env=_no_prompt(),
        )  # fmt: skip
        return done.returncode == 0

    got = 0
    with ThreadPoolExecutor(6) as pool:
        for ok in pool.map(lambda n: _safe(clone, n), names[: args.n]):
            got += ok
    print(f"{got} of {min(args.n, len(names))} repositories ready in {args.dir}")


def _no_prompt() -> dict:
    import os

    return {**os.environ, "GIT_TERMINAL_PROMPT": "0"}


def _safe(fn, *a):
    try:
        return fn(*a)
    except Exception:
        return False


def run(args) -> None:
    """Audit every app in its own process, so one bad repo cannot stop the study."""
    apps = [p for p in sorted(args.dir.iterdir()) if p.is_dir()]

    def one(app: Path) -> str:
        out = app.with_suffix(app.suffix + ".json")
        if out.exists():
            if not args.again:
                return "kept"
            out.unlink()  # a crash now must not leave the old answer behind
        code = (
            "import json,sys; from datatrail.audit.engine import Audit; a=Audit(sys.argv[1]); "
            "r=a.run(); r['proof']=a.prove_fix() if r['fixable'] else None; "
            "open(sys.argv[2],'w',encoding='utf8').write(json.dumps(r))"
        )
        try:
            done = subprocess.run(
                [sys.executable, "-c", code, str(app), str(out)],
                capture_output=True, text=True, timeout=args.timeout, cwd=ROOT,
            )  # fmt: skip
        except subprocess.TimeoutExpired:
            return f"timeout {app.name}"
        if done.returncode:
            last = (done.stderr.strip().splitlines() or ["?"])[-1]
            return f"error {app.name}: {last[:160]}"
        return "ok"

    with ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(one, apps))
    for r in results:
        if r not in ("ok", "kept"):
            print(r)
    print(Counter(r.split()[0] for r in results))


def report(args) -> None:
    rows = [json.loads(p.read_text("utf8")) for p in sorted(args.dir.glob("*.json"))]
    rows = [r for r in rows if r["stats"]["files"]]  # an empty clone is not an app
    # an app counts only if we could rebuild its database or read its rules, and it
    # stores personal data
    usable = [
        r for r in rows
        if any(s["kind"] in ("table", "view", "collection") and s["elements"] for s in r["stores"])
    ]  # fmt: skip

    def share(test, pool=usable) -> dict:
        n = sum(1 for r in pool if test(r))
        return {"apps": n, "of": len(pool), "percent": round(100 * n / len(pool), 1) if pool else 0}

    def has(rule, status=None, severity=None):
        return lambda r: any(
            i["rule"] == rule and (status is None or i["status"] == status)
            and (severity is None or i["severity"] in severity) for i in r["issues"]
        )  # fmt: skip

    def opened(who):
        return lambda r: any(
            s["status"] == who and s["kind"] != "files" and _strong(s) for s in r["stores"]
        )

    supa = [r for r in usable if "Supabase" in r["stack"] and r["stats"]["statements"]]
    fire = [r for r in usable if any(s["engine"] == "rules simulator" for s in r["stores"])]
    proofs = [p for r in usable if (p := r.get("proof")) and p["results"]]
    holes = [x for p in proofs for x in p["results"]]
    out = {
        "audited": len(rows),
        "usable": len(usable),
        "supabase": len(supa),
        "firebase": len(fire),
        "stranger_reads_contact_or_identity": share(opened("stranger")),
        "stranger_supabase": share(opened("stranger"), supa),
        "stranger_firebase": share(opened("stranger"), fire),
        "member_reads_others": share(
            lambda r: opened("stranger")(r) or opened("member")(r)
        ),
        "personal_data_in_logs": share(has("SEC-LOG-PII")),
        "shared_with_companies": share(
            lambda r: has("SHARE-THIRD-PARTY")(r) or has("CHILD-TRACK")(r)
        ),
        "master_key_in_code": share(
            lambda r: any(i["rule"] == "SEC-KEY" and i["severity"] in ("critical", "high")
                          for i in r["issues"])
        ),
        "no_privacy_notice_found": share(has("NOTICE-GAP")),
        "no_consent_found": share(has("CONSENT-GAP")),
        "no_deletion_found": share(has("ERASE-GAP")),
        "holes_attacked_again_after_fix": len(holes),
        "holes_closed_by_fix": sum(1 for h in holes if not h["after"]),
        "median_seconds": round(statistics.median(r["seconds"] for r in usable), 1),
        "statements_replayed": sum(r["stats"]["statements"] for r in supa),
        "code_files_read": sum(r["stats"]["files"] for r in usable),
        "leaked_types": dict(
            Counter(e for r in usable for e in r["leaked"]).most_common()
        ),
    }  # fmt: skip
    text = json.dumps(out, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf8")
    print(text)


_STRONG = {"AADHAAR", "PAN", "BANK_ACCOUNT", "CARD", "UPI", "MOBILE", "EMAIL", "ADDRESS", "DOB"}


def _strong(store: dict) -> bool:
    """Contact or identity data was among the columns that came back, not just a name."""
    seen = set(store["seen"])
    return any(c["name"] in seen and _STRONG & set(c["elements"]) for c in store["columns"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name, fn in (("fetch", fetch), ("run", run), ("report", report)):
        p = sub.add_parser(name)
        p.set_defaults(fn=fn)
        p.add_argument("--dir", type=Path, required=True)
        if name == "fetch":
            p.add_argument("--list", type=Path, required=True)
            p.add_argument("--n", type=int, default=100)
        if name == "run":
            p.add_argument("--jobs", type=int, default=4)
            p.add_argument("--timeout", type=int, default=240)
            p.add_argument("--again", action="store_true")
        if name == "report":
            p.add_argument("--out", type=Path)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
