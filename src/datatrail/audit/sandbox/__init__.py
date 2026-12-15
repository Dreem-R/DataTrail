"""Rebuild an app's Supabase database in memory and try to read it as a stranger.

    with Sandbox() as box:
        db = box.load(migrations)      # replay supabase/migrations in order
        box.seed(db)                   # fill it with made-up people
        box.attack(db)                 # read every table as nobody, then as someone else

Asking a real Postgres what its policies allow is more reliable than reading the SQL:
later migrations change earlier ones, policies combine, and views skip the policies of
the tables under them. The database is PGlite (Postgres compiled to WebAssembly) inside
a Node process: no Docker, no network, nothing on disk, and only synthetic rows.
"""

from __future__ import annotations

import json
import queue
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path

from datatrail.audit.hints import elements_for
from datatrail.audit.sandbox.people import People
from datatrail.common.elements import Element
from datatrail.detectors.names import tokenize

HERE = Path(__file__).parent
ROWS = 25
OWNER_NAMES = (
    "user_id", "owner_id", "owner", "created_by", "author_id", "profile_id", "customer_id",
    "uploaded_by", "account_id", "uid", "userid",
)  # fmt: skip


class SandboxError(RuntimeError):
    """The sandbox could not start or stopped answering."""


@dataclass
class Column:
    name: str
    type: str
    typtype: str = "b"
    category: str = ""
    generated: bool = False
    default: str | None = None
    labels: list[str] = field(default_factory=list)
    elements: tuple[Element, ...] = ()


@dataclass
class Relation:
    oid: int
    name: str
    kind: str  # r table, p partitioned, v view, m materialized view
    rls: bool
    options: str
    anon_select: bool
    auth_select: bool
    columns: list[Column] = field(default_factory=list)
    primary: list[str] = field(default_factory=list)
    foreign: dict[str, tuple[str, str, str]] = field(default_factory=dict)  # col -> schema, t, c
    checks: dict[str, str] = field(default_factory=dict)  # constraint name -> definition
    owner: str | None = None  # the column that says whose row it is
    policies: list[dict] = field(default_factory=list)

    @property
    def is_table(self) -> bool:
        return self.kind in ("r", "p")

    @property
    def elements(self) -> dict[str, tuple[Element, ...]]:
        return {c.name: c.elements for c in self.columns if c.elements}


@dataclass
class Database:
    applied: int = 0
    failed: list[dict] = field(default_factory=list)
    relations: dict[str, Relation] = field(default_factory=dict)
    policies: list[dict] = field(default_factory=list)
    buckets: list[dict] = field(default_factory=list)
    functions: list[dict] = field(default_factory=list)


def available() -> str | None:
    """None when the sandbox can run, otherwise what is missing."""
    if shutil.which("node") is None:
        return "Node.js is not installed"
    if not (HERE / "node_modules" / "@electric-sql" / "pglite").is_dir():
        return f"run `npm install` in {HERE}"
    return None


class Sandbox:
    def __init__(self, timeout: float = 120.0):
        missing = available()
        if missing:
            raise SandboxError(missing)
        self.timeout = timeout
        self.people = People(ROWS)
        self._replies: queue.Queue = queue.Queue()
        self._proc = subprocess.Popen(
            [shutil.which("node"), str(HERE / "runner.mjs")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=HERE,
            encoding="utf-8",
        )
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        for line in self._proc.stdout:
            self._replies.put(line)
        self._replies.put(None)

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.kill()
        self._proc.wait(timeout=10)

    def call(self, op: str, **args) -> dict:
        try:
            self._proc.stdin.write(json.dumps({"op": op, **args}) + "\n")
            self._proc.stdin.flush()
            line = self._replies.get(timeout=self.timeout)
        except (OSError, queue.Empty) as exc:
            self.close()
            raise SandboxError(f"the sandbox stopped during `{op}`") from exc
        if line is None:
            raise SandboxError(f"the sandbox exited during `{op}`")
        reply = json.loads(line)
        if not reply.pop("ok"):
            raise SandboxError(reply["error"])
        return reply

    # -------------------------------------------------------------- operations

    def load(self, migrations: list[tuple[str, str]], auto_grants: bool = True) -> Database:
        """Replay migrations. `auto_grants` is how Supabase projects made before
        30 May 2026 behave: every new table is reachable through the API."""
        reply = self.call(
            "load",
            migrations=[{"file": f, "sql": s} for f, s in migrations],
            autoGrants=auto_grants,
        )
        return parse_catalog(reply)

    def seed(self, db: Database) -> dict[str, dict]:
        tables = []
        for r in db.relations.values():
            if r.is_table:
                cols = [c for c in r.columns if not c.generated]
                rows = [[self.value(db, r, c, i) for c in cols] for i in range(ROWS)]
                if gives_power(r.name, [c.name for c in cols], rows[0]):
                    rows = rows[1:]  # our test user has just signed up: not staff
                tables.append({
                    "name": r.name,
                    "columns": [{"name": c.name, "type": c.type} for c in cols],
                    "checks": list(r.checks),
                    "rows": rows,
                })  # fmt: skip
        return self.call("seed", users=self.people.users(), tables=tables)["tables"]

    def attack(self, db: Database) -> dict:
        """Read (and try to change) everything as a stranger and as another user."""
        targets = []
        for r in db.relations.values():
            plain = [c.name for c in r.columns if not c.generated]
            targets.append({
                "name": r.name,
                "owner": r.owner,
                "writable": plain[-1] if r.is_table and plain else None,
            })  # fmt: skip
        functions = [
            f["name"] for f in db.functions
            if f["definer"] and f["anon"] and not f["required"] and f["returns"] != "trigger"
        ]  # fmt: skip
        me = self.people.users()[0]
        reply = self.call(
            "attack",
            targets=targets,
            functions=functions,
            me={"id": me["id"], "email": me["email"]},
        )
        results = {r["name"]: r for r in reply["results"]}
        for name, r in results.items():
            member = r["member"]
            if member.get("rows") and not db.relations[name].owner:
                member["others"] = self._not_mine(db.relations[name], member)
        return {"tables": results, "rpc": reply["rpc"]}

    def _not_mine(self, rel: Relation, answer: dict) -> int:
        """Other people's rows, for relations with no owner column: a view, or order items
        that belong to an order. Row 0 of every table was made for our own test user, so
        a row carrying any of their details is theirs."""
        if answer["rows"] > len(answer["sample"]):
            return answer["rows"] - 1
        me = {self.people[0].id, *self.people[0].values.values()}
        me |= {self.people.uuid(f"{rel.name}.{c.name}", 0) for c in rel.columns}
        me |= {self.people.uuid(f"{t}.{col}", 0) for _, t, col in rel.foreign.values()}
        return sum(
            not me.intersection(row.values()) and not any(row.get(k) == "1" for k in rel.primary)
            for row in answer["sample"]
        )

    def apply(self, sql: str) -> tuple[Database, list[dict]]:
        reply = self.call("apply", sql=sql)
        return parse_catalog(reply), reply["errors"]

    # ----------------------------------------------------------------- seeding

    def value(self, db: Database, r: Relation, c: Column, i: int, _depth: int = 0) -> str | None:
        """Row i belongs to person i in every table, so joins and policies behave."""
        ref = r.foreign.get(c.name)
        if ref and _depth < 6:
            schema, table, column = ref
            if schema == "auth" and table == "users":
                return self.people[i].id
            target = db.relations.get(table)
            if target is not None:
                if target.name == r.name:
                    return None if c.name not in r.primary else self._plain(r, c, i)
                col = next((x for x in target.columns if x.name == column), None)
                if col is not None:
                    return self.value(db, target, col, i, _depth + 1)
        return self._plain(r, c, i)

    def _plain(self, r: Relation, c: Column, i: int) -> str | None:
        person, kind, name = self.people[i], c.type.lower(), c.name.lower()
        if kind.endswith("[]") or c.category == "A":
            return "{}"
        if c.labels:
            return least_privileged(c.labels, c.default)
        if kind == "uuid":
            if name == r.owner or name in OWNER_NAMES:
                return person.id
            return self.people.uuid(f"{r.name}.{name}", i)
        if kind == "boolean":
            if not re.search(r"active|enabled", name):
                return "false"
            # off unless someone turns it on: then only some people have it on
            return "false" if (c.default or "").startswith("false") and i % 2 else "true"
        if kind in ("json", "jsonb"):
            return "{}"
        if kind == "date":
            return person.dob if Element.DOB in c.elements else f"2026-{1 + i % 12:02d}-{1 + i:02d}"
        if kind.startswith("timestamp"):
            return f"2026-{1 + i % 12:02d}-{1 + i:02d} 10:00:00"
        if kind.startswith("time"):
            return "10:00:00"
        if kind == "interval":
            return "1 day"
        if kind in ("smallint", "integer", "bigint") or kind.startswith("numeric") or (
            kind in ("real", "double precision", "money")
        ):  # fmt: skip
            if c.elements and kind in ("bigint", "numeric"):
                return re.sub(r"\D", "", person.value(c.elements[0])) or str(i + 1)
            options = literals(r, c.name)
            return options[0] if options else str(i + 1)
        if kind == "inet":
            return person.value(Element.IP_ADDRESS)
        if kind == "bytea":
            return "\\x00"
        if c.typtype not in ("b", "d") or kind in ("point", "polygon", "tsvector", "tstzrange"):
            return None
        if c.elements:
            text = person.value(c.elements[0])
        elif literals(r, c.name):
            return least_privileged(literals(r, c.name), c.default)
        elif re.search(r"(^|_)role$|(^|_)(type|status|plan|tier)$", name):
            text = least_privileged([], c.default) or ("user" if "role" in name else "basic")
        else:
            text = f"{name.replace('_', ' ')} {i + 1}"
        limit = re.search(r"\((\d+)\)", kind)
        return text[: int(limit[1])] if limit else text


_POWER = re.compile(
    r"admin|owner|manager|moderator|staff|super|root|service|doctor|teacher|faculty|lecturer|"
    r"instructor|employee|nurse|editor|operator",
    re.I,
)
_STAFF = frozenset(
    [
        "admin",
        "admins",
        "administrator",
        "administrators",
        "superadmin",
        "superadmins",
        "staff",
        "employee",
        "employees",
        "moderator",
        "moderators",
        "manager",
        "managers",
        "faculty",
        "teacher",
        "teachers",
        "lecturer",
        "lecturers",
        "instructor",
        "instructors",
        "doctor",
        "doctors",
        "nurse",
        "nurses",
        "operator",
        "operators",
    ]
)


def gives_power(table: str, columns: list[str], row: list[str | None]) -> bool:
    """Would this row make someone staff? Many apps check `exists (select 1 from admins
    where user_id = auth.uid())`, so just being in such a table is enough."""
    if _STAFF & set(tokenize(table)):
        return True
    return any(
        re.search(r"(^|_)role$", c, re.I) and _POWER.search(v or "")
        for c, v in zip(columns, row, strict=True)
    )


def least_privileged(options: list[str], default: str | None) -> str | None:
    """The attacker must be an ordinary user, so never seed someone as an admin."""
    quoted = re.match(r"'((?:[^']|'')*)'", default or "")
    if quoted and not _POWER.search(quoted[1]) and (not options or quoted[1] in options):
        return quoted[1]
    plain = [o for o in options if not _POWER.search(o)]
    return (plain or options or [None])[0]


def literals(r: Relation, column: str) -> list[str]:
    """Values a CHECK constraint allows: status in ('open', 'closed')."""
    for definition in r.checks.values():
        if re.search(rf"\(*\"?{re.escape(column)}\"?\)*(::\w+)?\s*=\s*(ANY|'|\d)", definition):
            found = re.findall(r"'([^']*)'", definition) or re.findall(r"\b\d+\b", definition)
            if found:
                return found
    return []


def parse_catalog(reply: dict) -> Database:
    db = Database(reply.get("applied", 0), reply.get("failed", []))
    by_oid: dict[int, Relation] = {}
    for r in reply["relations"]:
        rel = Relation(
            r["oid"], r["name"], r["kind"], r["rls"], r["options"], r["anon_select"],
            r["auth_select"],
        )  # fmt: skip
        by_oid[r["oid"]] = db.relations[r["name"]] = rel
    for c in reply["columns"]:
        rel = by_oid.get(c["oid"])
        if rel is not None:
            rel.columns.append(Column(
                c["name"], c["type"], c["typtype"], c["category"], bool(c["generated"]),
                c["def"], c["labels"] or [], _column_elements(c, rel.name),
            ))  # fmt: skip
    for k in reply["keys"]:
        rel = by_oid.get(k["oid"])
        if rel is None:
            continue
        if k["type"] == "p":
            rel.primary = k["cols"]
        elif k["type"] == "c":
            name = re.sub(r"\W", "", k["def"])  # only used to look up literals
            rel.checks[k.get("name") or name] = k["def"]
        elif k["type"] == "f":
            for col, ref in zip(k["cols"], k["ref_cols"], strict=False):
                rel.foreign[col] = (k["ref_schema"], k["ref_table"], ref)
    db.policies = reply["policies"]
    for p in db.policies:
        if p["schema"] == "public" and p["table"] in db.relations:
            db.relations[p["table"]].policies.append(p)
    db.buckets, db.functions = reply["buckets"], reply["functions"]
    for rel in db.relations.values():
        rel.owner = find_owner(db, rel)
    return db


def _column_elements(c: dict, table: str) -> tuple[Element, ...]:
    kind = c["type"].lower()
    if kind in ("boolean", "uuid") or kind.endswith("[]") or c["labels"]:
        return ()
    found = elements_for(c["name"], table)
    if kind.startswith(("timestamp", "time")) or kind in ("json", "jsonb"):
        return tuple(e for e in found if e is Element.DOB or kind.startswith("json"))
    if kind in ("integer", "smallint"):
        return tuple(e for e in found if e is Element.PIN_CODE)
    return found


def find_owner(db: Database, rel: Relation) -> str | None:
    """The column holding the user's id, if rows belong to users."""

    def is_user(table: str, depth: int = 0) -> bool:
        """profiles.id references auth.users.id, so profiles rows *are* users."""
        target = db.relations.get(table)
        if target is None or depth > 2:
            return False
        for col in target.primary:
            ref = target.foreign.get(col)
            if ref and (ref[0] == "auth" or is_user(ref[1], depth + 1)):
                return True
        return False

    owned = [
        col for col, (schema, table, _) in rel.foreign.items()
        if (schema == "auth" and table == "users") or is_user(table)
    ]  # fmt: skip
    if owned:
        return min(owned, key=lambda c: (c not in rel.primary, _owner_rank(c)))
    names = {c.name: c.type for c in rel.columns}
    # `customer_id` pointing at a customers table is that table's id, not a login
    return next(
        (n for n in OWNER_NAMES if names.get(n) in ("uuid", "text") and n not in rel.foreign), None
    )


def _owner_rank(name: str) -> int:
    return OWNER_NAMES.index(name) if name in OWNER_NAMES else len(OWNER_NAMES)
