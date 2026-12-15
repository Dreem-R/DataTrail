"""Audit one app: read it, rebuild its database, attack it, and explain what that means.

    report = audit("path/to/app")      # a JSON-ready dict
    proof = prove_fix("path/to/app")   # write a fix, apply it in the sandbox, attack again

The app's own code is never run, and no live system is contacted.
"""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from datatrail.audit import firebase as fb
from datatrail.audit.fixes import lets_everyone_in, supabase_fix
from datatrail.audit.hints import CONTACT, IDENTITY, LABELS, elements_for, sort_elements
from datatrail.audit.jsflow import FlowReport, analyse
from datatrail.audit.rules import DUTIES, IN_FORCE
from datatrail.audit.sandbox import ROWS, Database, Sandbox, SandboxError, available
from datatrail.audit.secrets import find_secrets
from datatrail.common.elements import Element
from datatrail.detectors.names import tokenize
from datatrail.scanner.code.parser import SKIP_DIRS

Emit = Callable[[str, str], None]

SEVERITY = ("critical", "high", "medium", "check")
_PRIVATE_FILES = frozenset(
    [
        "kyc",
        "id",
        "ids",
        "aadhaar",
        "aadhar",
        "pan",
        "passport",
        "document",
        "documents",
        "docs",
        "doc",
        "medical",
        "report",
        "reports",
        "prescription",
        "prescriptions",
        "resume",
        "resumes",
        "cv",
        "selfie",
        "selfies",
        "invoice",
        "invoices",
        "statement",
        "statements",
        "license",
        "licence",
        "proof",
        "proofs",
        "signature",
        "signatures",
        "card",
        "cards",
        "records",
    ]
)
_CHILD_WORDS = frozenset(
    [
        "child",
        "children",
        "kid",
        "kids",
        "student",
        "students",
        "school",
        "parent",
        "guardian",
        "grade",
        "classroom",
        "pupil",
    ]
)


def _quiet(stage: str, text: str) -> None:
    pass


def _find(root: Path, *patterns: str) -> list[Path]:
    out = []
    for pattern in patterns:
        for p in sorted(root.glob(pattern)):
            if p.is_file() and not SKIP_DIRS.intersection(p.relative_to(root).parts):
                out.append(p)
    return out


def find_migrations(root: Path) -> list[tuple[str, str]]:
    """The app's Supabase schema: its migrations folder, or a single schema file."""
    folders: dict[Path, list[Path]] = defaultdict(list)
    for p in _find(root, "**/supabase/migrations/*.sql", "**/supabase/migrations/*/migration.sql"):
        folders[p.parent if p.name != "migration.sql" else p.parent.parent].append(p)
    if folders:
        files = max(folders.values(), key=len)
    else:
        files = [
            p for p in _find(root, "supabase/**/*.sql", "*.sql", "db/*.sql", "database/*.sql",
                             "sql/*.sql", "schema/*.sql")
            if re.search(r"create\s+table", p.read_text("utf-8", "replace"), re.I)
            and "seed" not in p.name.lower()
        ]  # fmt: skip
        files = sorted(set(files))
    return [(p.relative_to(root).as_posix(), p.read_text("utf-8", "replace")) for p in files]


def _line_of(migrations: list[tuple[str, str]], kind: str, name: str) -> tuple[str, int] | None:
    """Where a table or view was last created."""
    pattern = re.compile(
        rf"create\s+(?:or\s+replace\s+)?(?:materialized\s+)?{kind}\s+(?:if\s+not\s+exists\s+)?"
        rf"(?:\"?public\"?\.)?\"?{re.escape(name)}\"?(?![\w\"])",
        re.I,
    )
    for file, sql in reversed(migrations):
        m = pattern.search(sql)
        if m:
            return file, sql.count("\n", 0, m.start()) + 1
    return None


class Audit:
    def __init__(self, root: str | Path, name: str | None = None, emit: Emit = _quiet):
        self.root = Path(root).resolve()
        self.name = name or self.root.name
        self.emit = emit
        self.issues: list[dict] = []
        self.stores: dict[str, dict] = {}
        self.limits: list[str] = []
        self.migrations = find_migrations(self.root)
        self.db: Database | None = None
        self.flows = FlowReport()
        self.rules = self._read_rules("firestore.rules")
        self.storage_rules = self._read_rules("storage.rules")
        self.exposed: list[str] = []
        self.open_buckets: list[str] = []
        self.open_rpc: list[str] = []
        self.deps = self._dependencies()

    # ----------------------------------------------------------------- reading

    def _read_rules(self, name: str) -> fb.Rules | None:
        found = _find(self.root, f"**/{name}")
        if not found:
            return None
        return fb.parse_rules(
            found[0].read_text("utf-8", "replace"), found[0].relative_to(self.root).as_posix()
        )

    def _dependencies(self) -> set[str]:
        out: set[str] = set()
        for p in _find(self.root, "package.json", "*/package.json", "*/*/package.json"):
            try:
                data = json.loads(p.read_text("utf-8", "replace"))
            except ValueError:
                continue
            if isinstance(data, dict):
                out |= set(data.get("dependencies") or {})
        return out

    def _snippet(self, file: str, line: int, around: int = 2) -> list[dict]:
        try:
            lines = (self.root / file).read_text("utf-8", "replace").splitlines()
        except OSError:
            return []
        start = max(0, line - 1 - around)
        return [
            {"n": i + 1, "text": _hide_keys(lines[i])[:180], "hit": i + 1 == line}
            for i in range(start, min(len(lines), line + around))
        ]

    def _at(self, file: str, line: int) -> dict:
        return {"file": file, "line": line, "code": self._snippet(file, line)}

    def issue(self, rule: str, severity: str, title: str, text: str, fix: str, *,
              status: str, elements=(), where=(), path=(), store=None) -> None:  # fmt: skip
        duty = DUTIES[rule]
        self.issues.append({
            "rule": rule,
            "severity": severity,
            "status": status,  # proved | simulated | setting | traced | found | missing
            "title": title,
            "text": text,
            "fix": fix,
            "elements": [e.value for e in sort_elements(elements)],
            "where": list(where),
            "path": list(path),
            "store": store,
            "duty": {"title": duty.title, "cite": duty.cite, "says": duty.says,
                     "penalty_crore": duty.penalty_crore},
        })  # fmt: skip

    # -------------------------------------------------------------------- run

    def run(self) -> dict:
        started = time.perf_counter()
        if not self.root.is_dir():
            raise FileNotFoundError(f"no such folder: {self.root}")
        self.emit("read", f"Reading {self.name}")
        with ThreadPoolExecutor(2) as pool:
            strict = None
            if self.migrations and available() is None:
                strict = pool.submit(self._new_defaults)
            self._supabase(strict)
        self._flows()
        self._firebase()
        self._flow_issues()
        self._secrets()
        self._paperwork()
        order = [e.value for e in LABELS]
        self.issues.sort(
            key=lambda i: (
                SEVERITY.index(i["severity"]),
                i["status"] != "proved",
                min((order.index(e) for e in i["elements"]), default=99),
            )
        )
        for n, i in enumerate(self.issues, 1):
            i["id"] = n
        self.emit("done", f"{len(self.issues)} findings")
        return self._report(time.perf_counter() - started)

    def _new_defaults(self) -> dict[str, bool]:
        """Which tables a stranger may ask for in a project made after 30 May 2026."""
        with Sandbox() as box:
            db = box.load(self.migrations, auto_grants=False)
            return {r.name: r.anon_select or r.auth_select for r in db.relations.values()}

    # --------------------------------------------------------------- supabase

    def _supabase(self, strict) -> None:
        if not self.migrations:
            if "@supabase/supabase-js" in self.deps:
                self.limits.append(
                    "This app uses Supabase but its migrations are not in the folder, so its "
                    "database could not be rebuilt and attacked."
                )
            return
        missing = available()
        if missing:
            self.limits.append(f"The database sandbox could not run: {missing}.")
            return
        self.emit("database", f"Replaying {len(self.migrations)} migration files in a sandbox")
        try:
            with Sandbox() as box:
                self.db = db = box.load(self.migrations)
                tables = [r for r in db.relations.values() if r.is_table]
                self.emit("database", f"Rebuilt {len(tables)} tables from {db.applied} statements")
                seeded = box.seed(db)
                rows = sum(t["rows"] for t in seeded.values())
                self.emit("attack", f"Filled them with {rows} made-up records of {ROWS} people")
                self.emit("attack", "Asking for every table without logging in")
                result = box.attack(db)
        except SandboxError as exc:
            self.limits.append(f"The database sandbox stopped: {exc}.")
            return
        try:
            reachable = strict.result() if strict else {}
        except SandboxError:
            reachable = {}
        real = [f for f in db.failed if not _harmless(f)]
        if real:
            self.limits.append(
                f"{len(real)} of {db.applied + len(real)} database statements could not be "
                f"replayed (first: {real[0]['file']}:{real[0]['line']}, {real[0]['error']})."
            )
        empty = [n for n, t in seeded.items() if not t["rows"]]
        if empty:
            self.limits.append(f"Not attacked, no test rows fitted: {', '.join(empty[:6])}.")
        for rel in db.relations.values():
            self._judge(rel, result["tables"][rel.name], reachable.get(rel.name, False))
        self._judge_rpc(result["rpc"])
        self._judge_buckets()

    def _judge(self, rel, r: dict, new_defaults: bool) -> None:
        elements = {e for es in rel.elements.values() for e in es}
        stranger, member = r["stranger"], r["member"]
        seen_s = _seen(rel, stranger)
        seen_m = _seen(rel, member) if member.get("others") else {}
        kind = "view" if not rel.is_table else "table"
        s_write = any((r.get("strangerWrite") or {}).get(v) for v in ("update", "delete"))
        m_write = rel.owner and any(
            (r.get("memberWrite") or {}).get(v) for v in ("update", "delete")
        )
        status = "stranger" if seen_s else "member" if seen_m else "safe"
        doubt = _doubt(self.db.failed, rel, open_now=status != "safe") if elements else None
        if doubt:
            status = "unsure"
            self.limits.append(
                f"`{rel.name}` looked {'open' if seen_s or seen_m else 'safe'}, but a security "
                f"statement for it could not be replayed ({doubt['file']}:{doubt['line']}), so "
                "check it by hand."
            )
        created = _line_of(self.migrations, "view" if kind == "view" else "table", rel.name)
        self.stores[rel.name] = {
            "name": rel.name, "kind": kind, "engine": "sandbox", "status": status,
            "columns": [{"name": c.name, "elements": [e.value for e in c.elements]}
                        for c in rel.columns],
            "elements": [e.value for e in sort_elements(elements)],
            "stranger_rows": stranger["rows"], "member_rows": member.get("others") or 0,
            "total_rows": ROWS, "stranger_write": s_write, "member_write": bool(m_write),
            "seen": [c for c in (seen_s or seen_m)],
            "sample": _sample(rel, stranger if seen_s else member if seen_m else None)
            if status != "unsure" else None,
            "new_defaults": new_defaults,
            "where": {"file": created[0], "line": created[1]} if created else None,
        }  # fmt: skip
        if status in ("safe", "unsure"):
            return
        self.exposed.append(rel.name)
        seen = seen_s or seen_m
        leaked = sort_elements(e for es in seen.values() for e in es)
        worst = min(0 if e in IDENTITY else 1 if e in CONTACT else 2 for e in leaked)
        rows = stranger["rows"] if seen_s else member["others"]
        what = _words(leaked)
        if seen_s:
            severity = "medium" if worst == 2 else "critical"
            title = f"Anyone on the internet can read {what} from `{rel.name}`"
            text = (
                f"We asked the rebuilt database for `{rel.name}` without logging in and got all "
                f"{rows} of {ROWS} test people back."
                if rows >= ROWS
                else f"Without logging in, we read {rows} of {ROWS} test people from `{rel.name}`."
            )
        else:
            severity = "high" if worst < 2 else "medium"
            title = f"Any signed-in user can read other people's {what} from `{rel.name}`"
            text = (
                f"Signed in as one ordinary test user, we read the records of {rows} other people. "
                "Anyone can sign up, so this is close to public."
            )
        if s_write or (m_write and not seen_s):
            text += " They can also change or delete them."
            if severity == "high" and worst == 0:
                severity = "critical"
        text += " " + self._why(rel)
        if worst == 2:
            text += " If these names are meant to be public, you can ignore this."
        if not new_defaults:
            text += (
                " Supabase projects created since 30 May 2026 no longer expose new tables by "
                "default, so check when this project was made."
            )
        self.issue(
            "SEC-ACCESS", severity, title, text,
            "Use the generated migration: it limits each row to the person it belongs to."
            if rel.owner or kind == "view"
            else "Use the generated migration, then add a column that says whose row it is.",
            status="proved", elements=leaked, store=rel.name,
            where=[self._at(*created)] if created else [],
        )  # fmt: skip

    def _why(self, rel) -> str:
        if rel.kind == "v":
            return (
                "It is a view, and views skip the row-level security of the tables under them "
                "unless `security_invoker` is on."
            )
        if rel.kind == "m":
            return "It is a materialized view, which cannot have row-level security."
        if not rel.rls:
            return "Row-level security was never switched on for this table."
        reads = [
            p for p in rel.policies
            if p["cmd"] in ("SELECT", "ALL") and p["permissive"] == "PERMISSIVE"
        ]  # fmt: skip
        # a policy that never asks who is reading is the likely culprit
        reads.sort(key=lambda p: (not lets_everyone_in(p["qual"]), "auth.uid" in (p["qual"] or "")))
        if not reads:
            return ""
        rule = re.sub(r"\s+", " ", reads[0]["qual"] or "true")
        rule = rule if len(rule) < 90 else rule[:87] + "..."
        return f"Security is on, but the policy “{reads[0]['name']}” lets them in when `{rule}`."

    def _judge_rpc(self, rpc: list[dict]) -> None:
        for f in rpc:
            found = {c: elements_for(c, f["name"]) for c in f.get("columns") or []}
            leaked = sort_elements(e for es in found.values() for e in es)
            if not f.get("rows") or not leaked:
                continue
            self.open_rpc.append(f["name"])
            self.issue(
                "SEC-ACCESS", "critical" if set(leaked) & (IDENTITY | CONTACT) else "medium",
                f"Anyone can call `{f['name']}()` and get {_words(leaked)}",
                "This database function runs with full rights, so row-level security does not "
                "apply, and strangers are allowed to call it.",
                "Use the generated migration, which stops strangers calling it.",
                status="proved", elements=leaked,
            )  # fmt: skip

    def _judge_buckets(self) -> None:
        for b in self.db.buckets:
            if not b["public"] or not _PRIVATE_FILES.intersection(tokenize(b["id"])):
                continue
            self.open_buckets.append(b["id"])
            where = next(
                ((f, s.count("\n", 0, s.index(b["id"])) + 1)
                 for f, s in self.migrations if b["id"] in s and "buckets" in s), None,
            )  # fmt: skip
            self._bucket(b["id"], "Every file in it has a public web address that works without "
                         "logging in.", where, "setting")  # fmt: skip

    def _bucket(self, name: str, text: str, where, status: str) -> None:
        self.stores[f"files:{name}"] = {
            "name": name, "kind": "files", "engine": "sandbox" if self.db else "rules simulator",
            "status": "stranger", "columns": [], "elements": [], "seen": [], "sample": None,
            "stranger_rows": 0, "member_rows": 0, "total_rows": 0, "stranger_write": False,
            "member_write": False, "new_defaults": True,
            "where": {"file": where[0], "line": where[1]} if where else None,
        }  # fmt: skip
        self.issue(
            "SEC-ACCESS", "critical", f"Uploaded files in `{name}` are open to everyone",
            f"The name suggests identity documents. {text}",
            "Make the storage private and hand out short-lived signed links instead.",
            status=status, store=f"files:{name}", where=[self._at(*where)] if where else [],
        )  # fmt: skip

    # --------------------------------------------------------------- firebase

    def _firebase(self) -> None:
        uses = any(p.startswith("firebase") for p in self.deps | self.flows.packages)
        colls = self.flows.collections
        if self.rules is None:
            if uses and colls:
                self.limits.append(
                    "This app writes to Firebase but firestore.rules is not in the folder, so who "
                    "can read the data could not be checked."
                )
        else:
            self.emit("attack", "Testing Firebase rules as a stranger, a member and the owner")
            for name in sorted(set(colls) | fb.collections_in(self.rules)):
                self._judge_collection(name, colls.get(name))
            if self.rules.errors:
                self.limits.append(f"A Firebase rule was not understood: {self.rules.errors[0]}.")
        if self.storage_rules is not None:
            names = self.flows.storage_paths | fb.collections_in(self.storage_rules)
            for name in sorted(names):
                access = fb.simulate(self.storage_rules, name)
                if access.can("stranger", "get", "list") and _PRIVATE_FILES.intersection(
                    tokenize(name)
                ):
                    line = access.because["stranger"][0].line
                    self._bucket(name, "The storage rules allow anyone to read it.",
                                 (self.storage_rules.file, line), "simulated")  # fmt: skip
        for file in _find(self.root, "database.rules.json", "*/database.rules.json"):
            rel = file.relative_to(self.root).as_posix()
            for path, who in fb.realtime_access(file.read_text("utf-8", "replace")).items():
                self.issue(
                    "SEC-ACCESS", "critical" if who == "stranger" else "high",
                    f"{'Anyone' if who == 'stranger' else 'Any signed-in user'} can read "
                    f"`{path}` in the Realtime Database",
                    "The rule at this path gives everything below it away.",
                    "Limit the rule to `auth.uid === $uid`.",
                    status="simulated", where=[self._at(rel, 1)],
                )  # fmt: skip

    def _judge_collection(self, name: str, fields: dict | None) -> None:
        access = fb.simulate(self.rules, name, fields)
        found = fb.field_elements(name, fields)
        elements = sort_elements(e for es in found.values() for e in es)
        who = next((w for w in ("stranger", "member") if access.can(w, "get", "list")), None)
        status = who if who and elements else "unsure" if elements and access.unsure() else "safe"
        where = next(iter((fields or {}).values()), None)
        self.stores[name] = {
            "name": name, "kind": "collection", "engine": "rules simulator", "status": status,
            "columns": [{"name": f, "elements": [e.value for e in found.get(f, ())]}
                        for f in fields or {}],
            "elements": [e.value for e in elements], "seen": list(found) if who else [],
            "sample": _fake_documents(found) if status in ("stranger", "member") else None,
            "stranger_rows": 0, "member_rows": 0, "total_rows": 0,
            "stranger_write": access.can("stranger", "update", "delete"),
            "member_write": access.can("member", "update", "delete"), "new_defaults": True,
            "where": {"file": where[0], "line": where[1]} if where else None,
        }  # fmt: skip
        if status in ("safe", "unsure"):
            if status == "unsure":
                self.limits.append(f"`{name}`: the rule depends on live data, so check it by hand.")
            return
        self.exposed.append(name)
        because = access.because[who][0]
        worst = min(0 if e in IDENTITY else 1 if e in CONTACT else 2 for e in elements)
        severity = "medium" if worst == 2 else "critical" if who == "stranger" else "high"
        timed = "request.time" in because.condition
        person = "Anyone on the internet" if who == "stranger" else "Any signed-in user"
        text = (
            f"The rule `{because.condition}` on line {because.line} is true for "
            f"{'someone who is not logged in' if who == 'stranger' else 'every account'}."
        )
        if timed:
            text += " This is Firebase's “test mode”, which is meant for the first days only."
        if access.can(who, "update", "delete"):
            text += " They can also change or delete the records."
        self.issue(
            "SEC-ACCESS", severity, f"{person} can read {_words(elements)} from `{name}`", text,
            "Use the generated rules: they limit each document to the person it belongs to.",
            status="simulated", elements=elements, store=name,
            where=[self._at(self.rules.file, because.line)],
        )  # fmt: skip

    # ------------------------------------------------------------------ flows

    def _flows(self) -> None:
        self.emit("flows", "Following personal data through the code")
        schema = None
        if self.db is not None:
            schema = {r.name: [c.name for c in r.columns] for r in self.db.relations.values()}
        self.flows = analyse(self.root, schema)
        self.emit(
            "flows",
            f"Followed {len(self.flows.flows)} flows across {self.flows.functions} functions "
            f"in {self.flows.files} files",
        )
        if self.flows.cut_short:
            self.limits.append("This app is very large, so some long data trails may be missing.")
        if self.flows.errors:
            self.limits.append(f"{len(self.flows.errors)} code files could not be read.")
        if self.db is not None:
            known = set(self.db.relations)
            extra = sorted(t for t in self.flows.tables_used if t not in known)
            if extra:
                self.limits.append(
                    "Used in the code but not created in the migrations, so not attacked: "
                    + ", ".join(f"`{t}`" for t in extra[:8])
                    + ("…" if len(extra) > 8 else ".")
                )

    def _path(self, flow) -> list[dict]:
        t, s = flow.taint, flow.sink
        out = [{"label": t.label, "file": t.file, "line": t.line, "kind": t.kind}]
        out += [{"label": x.label, "file": x.file, "line": x.line, "kind": "call"} for x in t.steps]
        out.append({"label": s.symbol, "file": s.file, "line": s.line, "kind": "sink"})
        return out

    def _flow_issues(self) -> None:
        logs, services = defaultdict(list), defaultdict(list)
        storage = defaultdict(list)
        for f in self.flows.flows:
            key = (f.sink.file, f.sink.line)
            if f.sink.kind == "log":
                logs[key].append(f)
            elif f.sink.kind == "service":
                services[f.sink.target].append(f)
            elif f.sink.kind == "storage":
                storage[key].append(f)

        for (file, line), flows in logs.items():
            elements = sort_elements(f.taint.element for f in flows)
            server = flows[0].sink.server
            identity = bool(set(elements) & IDENTITY)
            if not server and not set(elements) & (IDENTITY | CONTACT):
                continue
            longest = max(flows, key=lambda f: len(f.taint.steps))
            self.issue(
                "SEC-LOG-PII",
                "high" if server and identity else "medium",
                f"{_words(elements, cap=True)} printed to "
                f"{'the server logs' if server else 'the browser console'}",
                "Server logs are copied, kept for months and read by people who should never see "
                "this." if server else
                "Anyone using the same computer, any browser extension and any session-recording "
                "tool can read the console.",
                "Remove the log line, or mask the value before logging it.",
                status="traced", elements=elements, where=[self._at(file, line)],
                path=self._path(longest),
            )  # fmt: skip

        child = self._child_signals()
        for company, flows in services.items():
            elements = sort_elements(f.taint.element for f in flows)
            category = flows[0].sink.category
            where = [self._at(*k) for k in sorted({(f.sink.file, f.sink.line) for f in flows})]
            longest = max(flows, key=lambda f: (len(f.taint.steps), f.taint.kind == "form"))
            what, path = _words(elements, cap=True), self._path(longest)
            if any(f.sink.insecure for f in flows):
                self.issue(
                    "SEC-HTTP-OUT", "high", f"{what} sent to {company} without encryption",
                    "The address starts with http://, so anyone on the same Wi-Fi or network can "
                    "read it on the way.",
                    "Use an https:// address, or another provider if there is none.",
                    status="traced", elements=elements, where=where, path=path,
                )  # fmt: skip
                continue
            if child and category in ("analytics", "advertising"):
                self.issue(
                    "CHILD-TRACK", "high",
                    f"{what} sent to {company} from an app that looks made for children",
                    f"Words such as {_quote(child)} suggest users under 18. Tracking children is "
                    "barred unless an exemption applies.",
                    f"Remove {company}, or send it no personal data at all.",
                    status="traced", elements=elements, where=where, path=path,
                )  # fmt: skip
                continue
            self.issue(
                "SHARE-THIRD-PARTY", "high" if set(elements) & IDENTITY else "medium",
                f"{what} sent to {company} ({category})",
                "This can be lawful, but only if your notice names the purpose, people agreed to "
                "it and you have a contract with the company.",
                _share_fix(category), status="traced", elements=elements, where=where, path=path,
            )  # fmt: skip

        for (file, line), flows in storage.items():
            elements = sort_elements(f.taint.element for f in flows)
            if set(elements) & IDENTITY:
                self.issue(
                    "SEC-PLAINTEXT", "medium", f"{_words(elements, cap=True)} kept in the browser",
                    "Browser storage is plain text and any script on the page can read it.",
                    "Keep it on the server, or do not keep it at all.",
                    status="traced", elements=elements, where=[self._at(file, line)],
                    path=self._path(flows[0]),
                )  # fmt: skip

        clear = {Element.AADHAAR, Element.CARD, Element.BANK_ACCOUNT}
        plain = [
            (s, c["name"], e) for s in self.stores.values() if s["kind"] in ("table", "collection")
            for c in s["columns"] for e in c["elements"] if Element(e) in clear
        ]  # fmt: skip
        if plain:
            first = next((s["where"] for s, _, _ in plain if s["where"]), None)
            self.issue(
                "SEC-PLAINTEXT", "medium",
                f"{_words(sort_elements(Element(e) for *_, e in plain), cap=True)} stored as "
                "plain text",
                "Columns: " + ", ".join(f"`{s['name']}.{c}`" for s, c, _ in plain[:6])
                + ". If the database leaks, these numbers can be read straight away.",
                "Encrypt the value, or keep only the last four digits if that is all you need.",
                status="found", elements=[Element(e) for *_, e in plain],
                where=[self._at(first["file"], first["line"])] if first else [],
            )  # fmt: skip

    def _child_signals(self) -> list[str]:
        words: set[str] = set()
        for c in self.flows.collected:
            words |= set(tokenize(c.label))
        for s in self.stores.values():
            words |= set(tokenize(s["name"]))
            for c in s["columns"]:
                words |= set(tokenize(c["name"]))
        found = sorted(words & _CHILD_WORDS)
        return found if len(found) >= 2 else []

    # ------------------------------------------------------- secrets and duties

    def _secrets(self) -> None:
        self.emit("flows", "Looking for keys that visitors can download")
        for s in find_secrets(self.root):
            where = [self._at(s.file, s.line)]
            if s.full_access:
                self.issue(
                    "SEC-KEY", "critical" if s.in_browser else "high",
                    "The database master key is in code every visitor downloads" if s.in_browser
                    else f"A {s.name} is saved in the code",
                    f"{s.name}: {s.preview}. This key ignores every security rule, so whoever has "
                    "it can read, change or delete everything.",
                    "Cancel this key now and create a new one, then use it only on a server.",
                    status="found", where=where,
                )  # fmt: skip
            elif s.in_browser:
                self.issue(
                    "SEC-KEY", "medium", f"`{s.name}` ends up in the browser",
                    "Anyone can copy it from the page and use your account with that company. It "
                    "does not open your database, so this is a security risk more than a DPDP one.",
                    "Call the company from a server function and keep the key there.",
                    status="found", where=where,
                )  # fmt: skip

    def _paperwork(self) -> None:
        """Things the law needs that should be visible somewhere in the app."""
        self.checks = []
        if not (self.flows.collected or any(s["elements"] for s in self.stores.values())):
            return
        self.emit("duties", "Looking for a notice, consent and a way to delete data")
        text = "\n".join(
            p.read_text("utf-8", "replace")
            for p in _find(self.root, "**/*.tsx", "**/*.jsx", "**/*.ts", "**/*.js", "**/*.html",
                           "**/*.vue", "**/*.svelte")
            if p.stat().st_size < 400_000
        )  # fmt: skip
        tests = [
            ("NOTICE-GAP", "Privacy notice",
             r"privacy[\s\-_]*(policy|notice|statement)|[\"'/]privacy[\"'/]",
             "No privacy notice found",
             "People must be told what you collect and why, before or when you ask for it.",
             "Add a short notice listing each item you collect and its purpose."),
            ("CONSENT-GAP", "Consent",
             r"\bi\s+(agree|consent|accept)\b|\bconsent\b|you\s+agree\s+to|agree\s+to\s+(the|our)|"
             r"(accept|agreed?)(ed)?_?(terms|privacy)",
             "No consent step found",
             "The app collects personal data but we found no place where people agree to it.",
             "Add an unticked box that names the purpose, and store when each person agreed."),
            ("ERASE-GAP", "Deleting an account",
             r"delete[\s_\-]*(my[\s_\-]*)?(account|user|profile|data)|deleteUser|erase[\s_\-]*(my)?"
             r"[\s_\-]*data|close[\s_\-]*(my[\s_\-]*)?account|account[\s_\-]*deletion",
             "No way to delete an account found",
             "People can ask for their data to be erased, and you need a way to do it.",
             "Add a delete-account option that clears every table listed in this report."),
        ]  # fmt: skip
        for rule, label, pattern, title, why, fix in tests:
            found = bool(re.search(pattern, text, re.I))
            self.checks.append({"rule": rule, "label": label, "found": found})
            if not found:
                self.issue(rule, "check", title,
                           why + " It may exist outside this code, so please check.", fix,
                           status="missing")  # fmt: skip

    # ----------------------------------------------------------------- report

    def _graph(self) -> dict:
        """Data type -> code file -> destination, for the data map."""
        links: dict[tuple, dict] = {}
        ends: dict[str, dict] = {}

        def end(key: str, label: str, kind: str, status: str) -> str:
            ends.setdefault(key, {"id": key, "label": label, "kind": kind, "status": status})
            return key

        covered = set()
        for f in self.flows.flows:
            s = f.sink
            if s.kind == "table":
                store = self.stores.get(s.target)
                key = end(f"store:{s.target}", s.target, "database",
                          store["status"] if store else "unknown")  # fmt: skip
                covered.add((s.target, f.taint.element.value))
            elif s.kind == "auth":
                key = end("auth", s.target, "sign-in", "safe")
            elif s.kind == "log":
                key = end(f"log:{s.target}", s.target, "log", "log")
            elif s.kind == "storage":
                key = end("browser", "Browser storage", "log", "log")
            else:
                key = end(f"co:{s.target}", s.target, s.category, "company")
            link = (f.taint.element.value, s.file, key)
            links.setdefault(link, {
                "element": f.taint.element.value, "file": s.file, "end": key,
                "path": self._path(f),
            })  # fmt: skip
        for s in self.stores.values():
            for e in s["elements"]:
                if (s["name"], e) not in covered:
                    key = end(f"store:{s['name']}", s["name"], "database", s["status"])
                    file = s["where"]["file"] if s["where"] else "database"
                    links.setdefault((e, file, key), {
                        "element": e, "file": file, "end": key,
                        "path": [{"label": f"{s['name']} holds it", "kind": "sink",
                                  **(s["where"] or {"file": file, "line": 1})}],
                    })  # fmt: skip
        used = {link["element"] for link in links.values()}
        return {
            "elements": [e.value for e in LABELS if e.value in used],
            "files": sorted({link["file"] for link in links.values()}),
            "ends": list(ends.values()),
            "links": list(links.values()),
        }

    def _report(self, seconds: float) -> dict:
        total = stranger = member = 0
        for s in self.stores.values():
            if s["kind"] in ("table", "collection"):
                held = [c["name"] for c in s["columns"] if c["elements"]]
                total += len(held)
                hit = len([c for c in held if c in s["seen"]])
                stranger += hit if s["status"] == "stranger" else 0
                member += hit if s["status"] == "member" else 0
        stack = []
        if self.migrations or "@supabase/supabase-js" in self.deps:
            stack.append("Supabase")
        if self.rules or any(p.startswith("firebase") for p in self.deps | self.flows.packages):
            stack.append("Firebase")
        counts = {s: sum(1 for i in self.issues if i["severity"] == s) for s in SEVERITY}
        leaked = sort_elements(
            Element(e) for i in self.issues if i["status"] in ("proved", "simulated")
            for e in i["elements"] if self._who(i) == "stranger"
        )  # fmt: skip
        return {
            "name": self.name,
            "stack": stack,
            "seconds": round(seconds, 1),
            "labels": {e.value: text for e, text in LABELS.items()},
            "in_force": IN_FORCE,
            "stats": {
                "files": self.flows.files, "functions": self.flows.functions,
                "flows": len(self.flows.flows), "passes": self.flows.passes,
                "statements": self.db.applied if self.db else 0,
                "tables": len(self.stores), "people": ROWS,
            },
            "exposure": {"columns": total, "stranger": stranger, "member": member},
            "leaked": [e.value for e in leaked],
            "counts": counts,
            "collected": [
                {"element": c.element.value, "file": c.file, "line": c.line, "label": c.label}
                for c in self.flows.collected
            ],
            "stores": list(self.stores.values()),
            "issues": self.issues,
            "checks": self.checks,
            "graph": self._graph(),
            "limits": self.limits,
            "fixable": bool(self.exposed or self.open_buckets or self.open_rpc),
        }  # fmt: skip

    def _who(self, issue: dict) -> str:
        store = self.stores.get(issue["store"] or "")
        return store["status"] if store else "stranger"

    # -------------------------------------------------------------- fix proof

    def prove_fix(self) -> dict:
        """Write the fix, apply it to a fresh copy, and repeat the attack."""
        out = {"files": [], "results": [], "errors": []}
        if self.db is not None and (self.exposed or self.open_buckets or self.open_rpc):
            tables = [n for n in self.exposed if n in self.db.relations]
            sql = supabase_fix(self.db, tables, self.open_buckets, self.open_rpc)
            out["files"].append({"name": "supabase/migrations/datatrail_fix.sql", "text": sql})
            self.emit("fix", "Rebuilding the database from scratch")
            with Sandbox() as box:
                db = box.load(self.migrations)
                box.seed(db)
                before = box.attack(db)["tables"]
                self.emit("fix", "Applying the fix")
                fixed, out["errors"] = box.apply(sql)
                self.emit("fix", "Attacking it again")
                after = box.attack(fixed)["tables"]
            for name in tables:
                b, a = before[name], after[name]
                rel = fixed.relations[name]
                owner_ok = None
                if rel.owner:
                    owner_ok = (a["member"].get("mine") or 0) >= (b["member"].get("mine") or 0)
                out["results"].append({
                    "store": name,
                    "before": max(b["stranger"]["rows"], b["member"].get("others") or 0),
                    "after": max(a["stranger"]["rows"], a["member"].get("others") or 0),
                    "unit": "people's records", "owner_ok": owner_ok,
                })  # fmt: skip
            still = {b["id"] for b in fixed.buckets if b["public"]}
            for bucket in self.open_buckets:
                out["results"].append({"store": f"files:{bucket}", "before": 1,
                                       "after": int(bucket in still), "unit": "open folder",
                                       "owner_ok": None})  # fmt: skip
        self._prove_firebase(out)
        out["closed"] = sum(1 for r in out["results"] if not r["after"])
        self.emit("done", f"{out['closed']} of {len(out['results'])} holes closed")
        return out

    def _prove_firebase(self, out: dict) -> None:
        colls = self.flows.collections
        names = [n for n in self.exposed if self.stores[n]["engine"] == "rules simulator"]
        if self.rules is not None and names:
            self.emit("fix", "Rewriting the Firebase rules and testing them again")
            text = fb.fix_rules(self.rules, {n: colls.get(n) for n in names})
            out["files"].append({"name": self.rules.file, "text": text})
            fixed = fb.parse_rules(text, self.rules.file)
            for n in names:
                a = fb.simulate(fixed, n, colls.get(n))
                leak = a.can("stranger", "get", "list") or a.can("member", "get", "list")
                out["results"].append({"store": n, "before": 1, "after": int(leak),
                                       "unit": "open collection",
                                       "owner_ok": a.can("owner", "get")})  # fmt: skip
        folders = [
            s["name"] for k, s in self.stores.items()
            if k.startswith("files:") and s["engine"] == "rules simulator"
        ]  # fmt: skip
        if self.storage_rules is not None and folders:
            text = fb.fix_rules(self.storage_rules, dict.fromkeys(folders))
            out["files"].append({"name": self.storage_rules.file, "text": text})
            fixed = fb.parse_rules(text, self.storage_rules.file)
            for n in folders:
                leak = fb.simulate(fixed, n).can("stranger", "get", "list")
                out["results"].append({"store": f"files:{n}", "before": 1, "after": int(leak),
                                       "unit": "open folder", "owner_ok": None})  # fmt: skip


# ---------------------------------------------------------------------- helpers


def _seen(rel, answer: dict) -> dict[str, tuple[Element, ...]]:
    """Personal-data columns that came back."""
    if not answer.get("rows"):
        return {}
    got = set(answer.get("columns") or [])
    return {c: es for c, es in rel.elements.items() if c in got}


def _sample(rel, answer: dict | None) -> dict | None:
    """A few stolen rows to show. They are synthetic people from the sandbox."""
    if not answer or not answer.get("sample"):
        return None
    personal = [c for c in rel.elements if c in answer["columns"]]
    other = [c.name for c in rel.columns
             if c.name not in personal and c.name in answer["columns"] and c.type != "uuid"
             and not c.type.startswith("timestamp")]  # fmt: skip
    columns = (personal + other)[:6]
    return {"columns": columns, "personal": personal,
            "rows": [[r.get(c) for c in columns] for r in answer["sample"]]}  # fmt: skip


def _fake_documents(found: dict[str, tuple]) -> dict:
    from datatrail.audit.sandbox.people import People

    people = People(ROWS)
    columns = list(found)[:6]
    rows = [[people[i].value(found[c][0]) for c in columns] for i in range(6)]
    return {"columns": columns, "personal": columns, "rows": rows}


def _words(elements: list[Element], cap: bool = False, most: int = 3) -> str:
    """[MOBILE, EMAIL] -> "mobile numbers and emails"."""
    plural = {
        Element.AADHAAR: "Aadhaar numbers", Element.PAN: "PAN numbers",
        Element.BANK_ACCOUNT: "bank accounts", Element.CARD: "card numbers",
        Element.UPI: "UPI IDs", Element.MOBILE: "mobile numbers", Element.EMAIL: "emails",
        Element.DOB: "dates of birth", Element.ADDRESS: "addresses", Element.NAME: "names",
        Element.PIN_CODE: "PIN codes", Element.IFSC: "IFSC codes", Element.GSTIN: "GSTINs",
        Element.IP_ADDRESS: "IP addresses", Element.DEVICE_ID: "device IDs",
    }  # fmt: skip
    names = [plural[e] for e in elements]
    if len(names) > most:
        names = [*names[:most], f"{len(names) - most} more"]
    text = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    return text[0].upper() + text[1:] if cap else text


def _quote(words: list[str]) -> str:
    return " and ".join(f"“{w}”" for w in words[:2])


def _share_fix(category: str) -> str:
    return {
        "analytics": "Send a random user ID instead of real details.",
        "advertising": "Send nothing personal, or remove it.",
        "AI model": "Leave names and numbers out of the prompt; the model does not need them.",
        "error tracking": "Turn off personal data in the error tracker's settings.",
    }.get(category, "Send only what this company needs, and name it in your notice.")


def _doubt(failed: list[dict], rel, open_now: bool) -> dict | None:
    """A failed statement that could turn this table's answer around: one that closes it when
    it looked open, or one that opens it when it looked safe."""
    name = rf"(?:\"?public\"?\.)?\"?{re.escape(rel.name)}\"?(?![\w])"
    closes = (
        rf"alter\s+table.*\b{name}.*(enable|force)\s+row|revoke\b.*\bon\b.*{name}|"
        rf"(drop|alter)\s+policy\b.*\bon\s+{name}|create\s+policy\b.*\bon\s+{name}\s+as\s+restr|"
        rf"alter\s+view.*{name}.*security_invoker"
    )
    opens = (
        rf"create\s+policy\b.*\bon\s+{name}|grant\b.*\bon\b.*{name}|"
        rf"alter\s+table.*\b{name}.*disable\s+row"
    )
    for f in failed:
        if "already exists" not in f["error"] and re.match(
            closes if open_now else opens, f["statement"], re.I
        ):
            return f
    return None


def _harmless(failure: dict) -> bool:
    """Statements that cannot change who sees what: extensions, indexes, comments."""
    s = failure["statement"].lower()
    return bool(re.match(
        r"(create\s+extension|create\s+(unique\s+)?index|comment\s+on|alter\s+publication|"
        r"select\s+cron|insert\s+into|alter\s+(table|function|view|type|schema).*owner\s+to|"
        r"create\s+event\s+trigger|notify|set\s|drop\s+extension|alter\s+default|"
        r"analyze|vacuum)", s,
    ))  # fmt: skip


def _hide_keys(line: str) -> str:
    """Never show a key, even when it sits on the line we are pointing at."""
    line = re.sub(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}", "eyJ…(hidden by DataTrail)", line)
    return re.sub(r"\b(sb_secret_|sk-|sk_live_|rzp_live_|re_|AKIA)[\w-]{8,}", r"\1…(hidden)", line)


def audit(root: str | Path, name: str | None = None, emit: Emit = _quiet) -> dict:
    return Audit(root, name, emit).run()


def prove_fix(root: str | Path, emit: Emit = _quiet) -> dict:
    job = Audit(root, emit=emit)
    job.run()
    return job.prove_fix()
