"""Benchmark: how often does each method correctly say who can read a table?

    python eval/policy_benchmark.py

Each case is a small piece of Supabase SQL with a hand-written label: can a stranger read
it, can any signed-in member read other people's rows, or is it safe? Labels follow from
the documented rules of PostgreSQL row-level security, not from what DataTrail says.

Compared methods
  A  "RLS is on"           flag a table only when row-level security is off
  B  "RLS + obvious true"  A, plus flag a policy written as `using (true)`
  C  DataTrail             rebuild the database, seed it, and attack it

A and B read only the SQL text, as a quick script or a careful reviewer would. They are
our own baselines, not a measurement of any product.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from datatrail.audit.sandbox import Sandbox

ON = "alter table {t} enable row level security;"
OWN = "auth.uid() = user_id"


@dataclass(frozen=True)
class Case:
    name: str
    label: str  # stranger | member | safe
    sql: str  # {t} is the table; a case may define a view called {t}_v instead
    target: str = "{t}"


def policy(using: str, extra: str = "", name: str = "p", what: str = "select") -> str:
    return f'create policy "{name}" on {{t}} {extra} for {what} using ({using});'


CASES = [
    # plain mistakes
    Case("RLS never enabled", "stranger", ""),
    Case("policy written but RLS never enabled", "stranger", policy(OWN)),
    Case("using (true)", "stranger", ON + policy("true")),
    Case("for all using (true)", "stranger", ON + policy("true", what="all")),
    Case("RLS enabled then disabled later", "stranger",
         ON + policy(OWN) + "alter table {t} disable row level security;"),
    # always true, but not written as `true`
    Case("using (1 = 1)", "stranger", ON + policy("1 = 1")),
    Case("uid matches OR is null", "stranger", ON + policy(f"{OWN} or auth.uid() is null")),
    Case("column compared with itself", "stranger", ON + policy("user_id = user_id")),
    Case("second, generous policy", "stranger",
         ON + policy(OWN) + policy("id is not null", name="q")),
    Case("helper function that returns true", "stranger",
         "create function {t}_ok() returns boolean language sql stable as $$ select true $$;"
         + ON + policy("{t}_ok()")),
    # any signed-in account
    Case("auth.uid() is not null", "member", ON + policy("auth.uid() is not null")),
    Case("auth.role() = 'authenticated'", "member", ON + policy("auth.role() = 'authenticated'")),
    Case("to authenticated using (true)", "member",
         ON + 'create policy "p" on {t} for select to authenticated using (true);'),
    Case("checks that some profile exists, not whose", "member",
         "create table {t}_m (id uuid primary key); alter table {t}_m enable row level security;"
         + 'create policy "m" on {t}_m for select using (id = auth.uid());'
         + ON + policy("exists (select 1 from auth_people() where id = auth.uid())")),
    # leaks around a locked table
    Case("view over a locked table", "stranger",
         ON + policy(OWN) + "create view {t}_v as select user_id, phone from {t};", "{t}_v"),
    Case("security definer view filtered by role only", "member",
         ON + policy(OWN) + "create view {t}_v as select user_id, phone from {t} "
         "where auth.uid() is not null;", "{t}_v"),
    Case("materialized view over a locked table", "stranger",
         ON + policy(OWN) + "create materialized view {t}_v as select user_id, phone from {t};",
         "{t}_v"),
    # correct code that must not be flagged
    Case("owner only", "safe", ON + policy(OWN)),
    Case("owner only, cached uid", "safe", ON + policy("(select auth.uid()) = user_id")),
    Case("RLS on with no policy", "safe", ON),
    Case("restrictive policy over a generous one", "safe",
         ON + policy("true") + policy(OWN, "as restrictive", "q")),
    Case("generous policy dropped later", "safe",
         ON + policy("true") + policy(OWN, name="q") + 'drop policy "p" on {t};'),
    Case("RLS added in a later migration", "safe", "select 1;" + ON + policy(OWN)),
    Case("API access revoked, RLS off", "safe", "revoke all on {t} from anon, authenticated;"),
    Case("policy for service_role only", "safe",
         ON + 'create policy "p" on {t} for select to service_role using (true);'),
    Case("admin check through a function", "safe", ON + policy("is_admin(auth.uid())")),
    Case("insert open, reading closed", "safe",
         ON + policy(OWN) + 'create policy "i" on {t} for insert with check (true);'),
    Case("view with security_invoker", "safe",
         ON + policy(OWN) + "create view {t}_v with (security_invoker = on) as "
         "select user_id, phone from {t};", "{t}_v"),
    Case("view that filters by owner", "safe",
         ON + policy(OWN) + "create view {t}_v as select user_id, phone from {t} "
         "where user_id = auth.uid();", "{t}_v"),
    Case("view with API access revoked", "safe",
         ON + policy(OWN) + "create view {t}_v as select user_id, phone from {t}; "
         "revoke all on {t}_v from anon, authenticated;", "{t}_v"),
]  # fmt: skip

SHARED = """
create table app_admins (user_id uuid primary key);
alter table app_admins enable row level security;
create function is_admin(u uuid) returns boolean language sql stable security definer
  set search_path = public as $$ select exists (
    select 1 from app_admins a where a.user_id = u and false) $$;
create function auth_people() returns table (id uuid) language sql stable security definer as
  $$ select u.id from auth.users u $$;
"""


def build() -> list[tuple[str, str]]:
    files = [("000_shared.sql", SHARED)]
    for n, c in enumerate(CASES):
        table = f"c{n:02d}"
        files.append((f"{n + 1:03d}.sql", (
            f"create table {table} (id uuid primary key default gen_random_uuid(), "
            f"user_id uuid not null, phone text not null);\n" + c.sql.replace("{t}", table)
        )))  # fmt: skip
    return files


def baseline(case: Case, obvious_true: bool) -> bool:
    """Does reading the SQL text flag this case as exposed?"""
    enabled = "enable row level security" in case.sql and "disable row level" not in case.sql
    if not enabled:
        return True
    return obvious_true and bool(re.search(r"using \(true\)", case.sql))


def main() -> int:
    with Sandbox() as box:
        db = box.load(build())
        if db.failed:
            print(json.dumps(db.failed, indent=2))
            return 1
        box.seed(db)
        tables = box.attack(db)["tables"]

    def ours(n: int, c: Case) -> str:
        r = tables[c.target.replace("{t}", f"c{n:02d}")]
        if r["stranger"]["rows"]:
            return "stranger"
        return "member" if r["member"].get("others") else "safe"

    rows = []
    print(f"{'case':<46} {'label':<9} {'A':<5} {'B':<5} DataTrail")
    for n, c in enumerate(CASES):
        a, b, got = baseline(c, False), baseline(c, True), ours(n, c)
        truth = c.label != "safe"
        rows.append((truth, a, b, got != "safe", got == c.label))
        mark = lambda said, truth=truth: "ok" if said is truth else "WRONG"  # noqa: E731
        verdict = got if got == c.label else f"WRONG ({got})"
        print(f"{c.name:<46} {c.label:<9} {mark(a):<5} {mark(b):<5} {verdict}")

    out = {"cases": len(rows), "exposed": sum(r[0] for r in rows), "methods": {}}
    for col, name in ((1, "A: RLS is on"), (2, "B: RLS + obvious true"), (3, "C: DataTrail")):
        tp = sum(r[0] and r[col] for r in rows)
        fp = sum(not r[0] and r[col] for r in rows)
        fn = sum(r[0] and not r[col] for r in rows)
        out["methods"][name] = {
            "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0,
            "recall": round(tp / (tp + fn), 3),
            "missed": fn,
            "false_alarms": fp,
        }
    out["datatrail_exact_level"] = f"{sum(r[4] for r in rows)} of {len(rows)}"
    print(json.dumps(out, indent=2))
    Path(__file__).with_name("policy_benchmark.json").write_text(json.dumps(out, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
