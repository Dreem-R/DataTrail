"""Write the migration that closes what the sandbox got into."""

from __future__ import annotations

import re

from datatrail.audit.sandbox import Database, Relation


def q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


_AUTH_ONLY = re.compile(
    r"auth\.(uid|role|jwt|email)\(\)|'[^']*'(::\w+)?|\bas\s+\w+|"
    r"\b(select|is|not|null|true|false|and|or|text|uuid|in|any|array|jsonb?)\b|->>?|::",
    re.I,
)


def lets_everyone_in(condition: str | None) -> bool:
    """True for `true`, `auth.uid() is not null`, `auth.role() = 'authenticated'`: a policy
    that never looks at whose row it is."""
    return not re.search(r"[A-Za-z_]\w*", _AUTH_ONLY.sub(" ", condition or "true"))


def owner_condition(db: Database, rel: Relation, depth: int = 0) -> str | None:
    """SQL that is true only for the person a row belongs to."""
    if rel.owner:
        kind = next(c.type for c in rel.columns if c.name == rel.owner)
        cast = "" if kind == "uuid" else "::text"
        return f"(select auth.uid()){cast} = {q(rel.name)}.{q(rel.owner)}"
    if depth:
        return None
    for col, (schema, table, ref) in rel.foreign.items():  # an order item belongs to its order
        parent = db.relations.get(table) if schema == "public" else None
        if parent is None or parent is rel:
            continue
        inner = owner_condition(db, parent, depth + 1)
        if inner:
            return (
                f"exists (select 1 from public.{q(table)}\n"
                f"    where {q(table)}.{q(ref)} = {q(rel.name)}.{q(col)} and {inner})"
            )
    return None


def fix_table(db: Database, rel: Relation) -> list[str]:
    name = f"public.{q(rel.name)}"
    if rel.kind == "v":
        return [
            f"-- {rel.name}: a view ignores the policies of the tables under it unless told not to",
            f"alter view {name} set (security_invoker = on);",
        ]
    if rel.kind == "m":
        return [
            f"-- {rel.name}: a materialized view cannot have policies, so keep it server-side",
            f"revoke select on {name} from anon, authenticated;",
        ]
    out = [f"-- {rel.name}"]
    had_rls = rel.rls
    if not had_rls:
        out.append(f"alter table {name} enable row level security;")
    commands = set()
    for p in rel.policies:
        condition = p["qual"] if p["qual"] is not None else p["with_check"]
        if p["permissive"] == "PERMISSIVE" and lets_everyone_in(condition):
            out.append(f"drop policy {q(p['name'])} on {name};")
            commands.add(p["cmd"].lower())
    if not had_rls:
        commands = {"all"}
    if not commands:
        out.append("-- its policies let people in on purpose or by role: a person must decide")
        return out
    condition = owner_condition(db, rel)
    if condition is None:
        out.append("-- no column says whose row this is: only your server can use it for now")
        return out
    if "all" in commands:
        commands = {"all"}
    for command in sorted(commands):
        clauses = []
        if command != "insert":
            clauses.append(f"  using ({condition})")
        if command in ("insert", "update", "all"):
            clauses.append(f"  with check ({condition})")
        title = "own rows" if command == "all" else f"{command} own rows"
        out.append(
            f"create policy {q('DataTrail: ' + title)} on {name}\n"
            f"  for {command} to authenticated\n" + "\n".join(clauses) + ";"
        )
    return out


def supabase_fix(db: Database, exposed: list[str], buckets: list[str], rpc: list[str]) -> str:
    """One migration covering every exposed table, view, bucket and function."""
    parts = [
        "-- Written by DataTrail. Review it, then save it as a new file in supabase/migrations/."
    ]
    # views last: they lean on the policies of their tables
    for name in sorted(exposed, key=lambda n: (not db.relations[n].is_table, n)):
        parts.append("\n".join(fix_table(db, db.relations[name])))
    for bucket in buckets:
        safe = bucket.replace("'", "''")
        parts.append(
            f"-- {bucket}: stop serving these files at a public web address\n"
            f"update storage.buckets set public = false where id = '{safe}';"
        )
    for name in rpc:
        parts.append(
            f"-- {name}(): runs with full rights, so strangers must not call it\n"
            f"revoke execute on function public.{q(name)}() from public, anon;"
        )
    return "\n\n".join(parts) + "\n"
