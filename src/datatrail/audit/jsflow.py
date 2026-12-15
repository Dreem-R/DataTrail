"""Follow personal data through a JavaScript/TypeScript app, across files.

The Express scanner (`datatrail.scanner.code`) links a request field to a sink inside
one handler. Apps built on Supabase or Firebase have no handler: a React form calls a
helper in another file, which writes to the database from the browser. This module
follows the value the whole way:

    Kyc.tsx  aadhaar (form)  ->  saveKyc() in api.ts  ->  logger.debug() in logger.ts
                                                      ->  supabase.from("kyc").insert()

How it works: every variable, parameter and return value in the project has an abstract
value (`Val`) holding the personal data that may reach it. All files are evaluated
repeatedly until nothing changes (a fixpoint). Values flow through assignments, object
fields, React state and props, function calls between files, `await`/`.then`, and the
network hop from `functions.invoke()` or `fetch("/api/..")` to its server handler.

It over-approximates on purpose: branches and statement order are ignored, and one
function's callers are merged. It never runs the app and never sees real values.
"""

from __future__ import annotations

import posixpath
import re
import sys
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path

from datatrail.audit.hints import elements_for
from datatrail.audit.services import GLOBAL_SERVICES, HOSTS, SERVICES
from datatrail.common.elements import Element
from datatrail.scanner.code.parser import ParsedFile, iter_source_files, parse_file
from datatrail.scanner.code.sinks import host_of

MAX_FILE_BYTES = 400_000
MAX_PASSES = 12
MAX_SECONDS = 45  # a very large app stops here, after at least two passes
MAX_STEPS = 8
MAX_PER_ELEMENT = 5

# How sure we are about where a value starts, best first.
KIND_RANK = {"form": 0, "request": 1, "db": 2, "name": 3, "param": 4}

_SANITIZER = re.compile(r"mask|redact|anonymi|hash|encrypt|sha256|bcrypt|tokeni[sz]e|scrub", re.I)
_PREDICATE = re.compile(
    r"^(is|has|validate|check|verify|test|includes|startsWith|endsWith|indexOf|search|some|every|"
    r"exists|localeCompare|charCodeAt)([A-Z_]|$)"
)
_PASS_ARGS = re.compile(
    r"^(JSON\.(stringify|parse)|String|Number|encodeURIComponent|encodeURI|btoa|atob|"
    r"structuredClone|Object\.(assign|entries|values|fromEntries|freeze)|Array\.from|"
    r"Promise\.(all|resolve|allSettled)|URLSearchParams|Blob|Buffer\.from|qs\.stringify|"
    r"(React\.)?(useMemo|useCallback|memo|forwardRef)|withAuth|asyncHandler|useDebounce)$"
)
_CALLBACK_METHODS = frozenset(
    {"map", "forEach", "filter", "flatMap", "find", "reduce", "then", "some", "every", "sort"}
)
_LOG_METHODS = frozenset(
    {"log", "info", "warn", "error", "debug", "trace", "dir", "table", "fatal"}
)
_LOGGERS = frozenset({"console", "logger", "log", "winston", "pino"})
_WRITE = frozenset({"insert", "update", "upsert"})
_HTTP = frozenset({"get", "post", "put", "patch", "delete", "request"})
_FS_WRITE = frozenset({"addDoc", "setDoc", "updateDoc", "set", "push", "update", "create"})
_AUTH_CALLS = frozenset({"signUp", "updateUser", "signInWithOtp", "signInWithPassword"})
_INPUT_TAG = re.compile(r"input|textarea|field|control|select|otp", re.I)
_SKIP_FILE = re.compile(
    r"\.min\.js$|\.(test|spec|stories|config)\.[cm]?[tj]sx?$|/__tests__/|/(database\.types|"
    r"supabase/types|routeTree\.gen)\.ts$"
)


@dataclass(frozen=True)
class Step:
    file: str
    line: int
    label: str


@dataclass(frozen=True)
class Taint:
    """One piece of personal data, where it starts, and the calls it went through."""

    element: Element
    kind: str
    file: str
    line: int
    label: str
    steps: tuple[Step, ...] = ()

    @property
    def key(self):
        return (self.element, self.file, self.line)


@dataclass(frozen=True)
class Sink:
    """Where personal data ends up."""

    kind: str  # table | auth | log | service | storage
    target: str  # table name, company, "Browser console", ...
    file: str
    line: int
    symbol: str
    category: str = ""
    insecure: bool = False  # plain http://
    server: bool = False
    in_url: bool = False


@dataclass(frozen=True)
class Flow:
    taint: Taint
    sink: Sink


@dataclass(frozen=True)
class Collected:
    element: Element
    file: str
    line: int
    label: str


class Val:
    """What may be inside a variable. Only ever grows, so the fixpoint ends."""

    __slots__ = (
        "taints", "fields", "funcs", "setter", "lit", "pkg", "ref", "kind", "open", "label",
    )  # fmt: skip

    def __init__(
        self,
        taints: Iterable[Taint] = (),
        *,
        kind: str | None = None,
        open: bool = False,
        label: str = "",
        lit: str | None = None,
        ref: tuple[str, str] | None = None,
        pkg: str | None = None,
    ):
        self.taints: dict = {t.key: t for t in taints}
        self.fields: dict[str, Val] = {}
        self.funcs: set[Func] = set()
        self.setter: Val | None = None  # setX: calling this writes to that state
        self.lit = lit  # a string constant, e.g. an API base URL
        self.pkg = pkg  # npm package this object comes from
        self.ref = ref  # a database table, collection or bucket handle
        self.kind = kind  # unknown fields of this value start as `kind`
        self.open = open  # unknown members return the value itself (db snapshots)
        self.label = label

    def deep(self, _seen: set | None = None) -> list[Taint]:
        """Every piece of personal data in this value or any of its fields."""
        seen = _seen if _seen is not None else set()
        if id(self) in seen:
            return []
        seen.add(id(self))
        out = list(self.taints.values())
        for f in self.fields.values():
            out += f.deep(seen)
        return out


class Func:
    __slots__ = ("node", "file", "scope", "ret", "name")

    def __init__(self, node, file, scope, name):
        self.node, self.file, self.scope, self.name = node, file, scope, name
        self.ret = Val()


class Scope:
    __slots__ = ("vars", "parent", "func")

    def __init__(self, parent=None, func=None):
        self.vars: dict[str, Val] = {}
        self.parent, self.func = parent, func

    def find(self, name: str) -> Val | None:
        s = self
        while s is not None:
            if name in s.vars:
                return s.vars[name]
            s = s.parent
        return None


@dataclass
class Module:
    path: str  # relative, posix
    parsed: ParsedFile
    scope: Scope
    server: bool
    route: str | None
    form_fields: dict[str, int] = field(default_factory=dict)


@dataclass
class FlowReport:
    files: int = 0
    functions: int = 0
    passes: int = 0
    cut_short: bool = False
    flows: list[Flow] = field(default_factory=list)
    collected: list[Collected] = field(default_factory=list)
    tables_used: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    collections: dict[str, dict[str, tuple[str, int]]] = field(default_factory=dict)
    storage_paths: set[str] = field(default_factory=set)
    packages: set[str] = field(default_factory=set)
    errors: dict[str, str] = field(default_factory=dict)


def is_server(path: str, source: bytes = b"") -> bool:
    """Does this file run on a server (so its logs are kept) rather than in a browser?"""
    p = "/" + path
    if re.search(r"/(supabase/functions|functions/src|pages/api|server|backend|api-server)/", p):
        return True
    if re.search(r"/app/(.*/)?route\.(t|j)sx?$", p) or re.search(r"/middleware\.[tj]s$", p):
        return True
    head = source[:400]
    return b'"use server"' in head or b"'use server'" in head or b"express()" in source


def route_of(path: str) -> str | None:
    """The address a server file answers on, so a fetch can be joined to its handler."""
    m = re.search(r"supabase/functions/([^/]+)/", path)
    if m:
        return f"fn:{m[1]}"
    m = re.search(r"(?:^|/)app/((?:.*/)?api/.*)/route\.[tj]sx?$", path)
    if m:
        return "/" + m[1]
    m = re.search(r"(?:^|/)pages/(api/.*?)(?:/index)?\.[tj]sx?$", path)
    return "/" + m[1] if m else None


class Project:
    def __init__(self, root: Path, schema: dict[str, list[str]] | None = None):
        self.root = Path(root)
        self.schema = schema or {}  # table -> column names
        self.modules: dict[str, Module] = {}
        self.funcs: dict[tuple[str, int], Func] = {}
        self.routes: dict[str, Val] = defaultdict(Val)
        self.report = FlowReport()
        self.sinks: dict[tuple[Sink, Element], Taint] = {}
        self.collected: dict[tuple[str, int, Element], Collected] = {}
        self.changed = False
        self.m: Module  # the module being evaluated

    # ------------------------------------------------------------------ setup

    def load(self, on_file: Callable[[str], None] | None = None) -> None:
        for path in iter_source_files(self.root):
            rel = path.relative_to(self.root).as_posix() if path != self.root else path.name
            if _SKIP_FILE.search("/" + rel):
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    self.report.errors[rel] = "skipped: too large"
                    continue
                parsed = parse_file(path)
            except (OSError, ValueError) as exc:
                self.report.errors[rel] = type(exc).__name__
                continue
            server = is_server(rel, parsed.source)
            self.modules[rel] = Module(rel, parsed, Scope(), server, route_of(rel))
            if on_file:
                on_file(rel)
        self.report.files = len(self.modules)

    def run(self, on_file: Callable[[str], None] | None = None) -> FlowReport:
        sys.setrecursionlimit(max(sys.getrecursionlimit(), 12_000))
        self.load(on_file)
        for m in self.modules.values():
            self.m = m
            self._scan_forms(m)
            self._imports(m)
        started = time.monotonic()
        for n in range(MAX_PASSES):
            self.changed = False
            self.sinks.clear()
            for m in self.modules.values():
                self.m = m
                try:
                    self.block(m.parsed.root, m.scope)
                except RecursionError:
                    self.report.errors[m.path] = "skipped: too deeply nested"
            self.report.passes = n + 1
            if not self.changed:
                break
            if n and time.monotonic() - started > MAX_SECONDS:
                self.report.cut_short = True
                break
        self.report.functions = len(self.funcs)
        self.report.flows = sorted(
            (Flow(t, s) for (s, _), t in self.sinks.items()),
            key=lambda f: (f.sink.file, f.sink.line, f.taint.element),
        )
        self.report.collected = sorted(
            self.collected.values(), key=lambda c: (c.file, c.line, c.element)
        )
        return self.report

    @staticmethod
    def _walk(node):
        stack = [node]
        while stack:
            n = stack.pop()
            yield n
            stack.extend(reversed(n.named_children))

    def _scan_forms(self, m: Module) -> None:
        """Form inputs, and names registered with a form library: register("phone")."""
        for n in self._walk(m.parsed.root):
            if n.type == "call_expression":
                fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
                if fn is None or args is None or not args.named_children:
                    continue
                if self.text(fn).split(".")[-1] == "register":
                    name = self._str(args.named_children[0])
                    if name:
                        m.form_fields.setdefault(name, self.line(n))
            elif n.type in ("jsx_self_closing_element", "jsx_opening_element"):
                tag = n.child_by_field_name("name")
                if tag is not None and _INPUT_TAG.search(self.text(tag)):
                    self._input(m, n)

    def _input(self, m: Module, n) -> None:
        attrs: dict[str, str] = {}
        for a in n.named_children:
            if a.type == "jsx_attribute" and len(a.named_children) == 2:
                key, value = a.named_children
                if value.type == "jsx_expression" and value.named_children:
                    value = value.named_children[0]
                attrs[self.text(key)] = self._str(value) or self.text(value)
            elif a.type == "jsx_expression":
                reg = re.search(r"register\(\s*[\"'`]([\w.]+)", self.text(a))
                if reg:
                    attrs["name"] = reg[1]
        line = self.line(n)
        if re.fullmatch(r"[\w.]+", attrs.get("name", "")):
            m.form_fields.setdefault(attrs["name"], line)
        for key in ("name", "id", "value", "placeholder", "label", "type"):
            raw = attrs.get(key, "")
            if not raw or len(raw) > 60:
                continue
            name = {"tel": "phone"}.get(raw, raw) if key == "type" else raw.split(".")[-1]
            found = elements_for(name, "form")
            for e in found:
                self.collected.setdefault((m.path, line, e), Collected(e, m.path, line, raw))
            if found:
                return

    # ---------------------------------------------------------------- imports

    def _resolve(self, m: Module, spec: str) -> str | None:
        if spec.startswith("."):
            bases = [posixpath.normpath(posixpath.join(posixpath.dirname(m.path), spec))]
        elif spec.startswith(("@/", "~/", "src/")):
            tail = spec.split("/", 1)[1]
            # the alias points at src/ or the app root, possibly inside a monorepo package
            prefix = m.path.split("src/")[0] if "src/" in m.path else ""
            bases = [prefix + "src/" + tail, prefix + tail, "src/" + tail, tail, "app/" + tail]
        else:
            return None
        for base in bases:
            stem = re.sub(r"\.(js|jsx|mjs)$", "", base)
            candidates = [base]
            candidates += [stem + ext for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs")]
            candidates += [f"{base}/index{ext}" for ext in (".ts", ".tsx", ".js", ".jsx")]
            for cand in candidates:
                if cand in self.modules:
                    return cand
        return None

    def _slot(self, scope: Scope, name: str) -> Val:
        return scope.vars.setdefault(name, Val())

    def _imports(self, m: Module) -> None:
        for n in m.parsed.root.named_children:
            if n.type not in ("import_statement", "export_statement"):
                continue
            src = n.child_by_field_name("source")
            if src is None:
                continue
            spec = self._str(src) or ""
            found = self._resolve(m, spec)
            target = self.modules[found].scope if found else None
            pkg = re.sub(r"^npm:|^https://esm\.sh/|^jsr:", "", spec)
            pkg = re.sub(r"(?<=.)@[\^~]?\d.*$", "", pkg)
            if target is None:
                self.report.packages.add(pkg)

            def slot(name: str, target=target, pkg=pkg) -> Val:
                if target is not None:
                    return self._slot(target, name)
                return Val(pkg=pkg)

            for c in self._walk(n):
                if c.type == "import_clause":
                    for k in c.named_children:
                        if k.type == "identifier":
                            m.scope.vars[self.text(k)] = slot("default")
                        elif k.type == "namespace_import":
                            ns = Val(pkg=None if target is not None else pkg)
                            if target is not None:
                                ns.fields = target.vars  # a live view of that module
                            m.scope.vars[self.text(k.named_children[0])] = ns
                elif c.type in ("import_specifier", "export_specifier"):
                    name = self.text(c.child_by_field_name("name"))
                    alias = c.child_by_field_name("alias")
                    m.scope.vars[self.text(alias) if alias else name] = slot(name)
            if n.type == "export_statement" and target and self.text(n)[6:].lstrip()[:1] == "*":
                for name, val in target.vars.items():
                    m.scope.vars.setdefault(name, val)

    # ---------------------------------------------------------------- helpers

    def text(self, node) -> str:
        return self.m.parsed.text(node)

    def _str(self, node) -> str | None:
        if node is None:
            return None
        if node.type == "string":
            return self.text(node)[1:-1]
        if node.type == "template_string":
            head, sep, _ = self.text(node)[1:-1].partition("${")
            return head + sep
        return None

    @staticmethod
    def line(node) -> int:
        return node.start_point[0] + 1

    def born(self, name: str, node, kind: str, context: str = "", label: str = "") -> list[Taint]:
        """New taints for a name that means personal data."""
        return [
            Taint(e, kind, self.m.path, self.line(node), label or name)
            for e in elements_for(name, context)
        ]

    def join(self, dst: Val, src: Val | None, step: Step | None = None, _depth: int = 0) -> None:
        """Add everything in `src` to `dst`; note it if `dst` learned something."""
        if src is None or src is dst or _depth > 5:
            return
        for key, t in list(src.taints.items()):
            if key in dst.taints:
                continue
            if sum(1 for k in dst.taints if k[0] == t.element) >= MAX_PER_ELEMENT:
                continue
            if step and len(t.steps) < MAX_STEPS and step not in t.steps:
                t = replace(t, steps=(*t.steps, step))
            dst.taints[key] = t
            self.changed = True
        if src.funcs - dst.funcs:
            dst.funcs |= src.funcs
            self.changed = True
        for attr in ("setter", "pkg", "ref", "kind", "lit"):
            if getattr(dst, attr) is None and getattr(src, attr) is not None:
                setattr(dst, attr, getattr(src, attr))
                self.changed = True
        if src.open and not dst.open:
            dst.open = True
            self.changed = True
        if src.label and not dst.label:
            dst.label = src.label
        if src.fields is not dst.fields:
            for name, f in list(src.fields.items()):
                if f is dst:
                    continue
                if name not in dst.fields:
                    if len(dst.fields) > 120:
                        break
                    dst.fields[name] = Val()
                self.join(dst.fields[name], f, step, _depth + 1)

    def temp(self, dst: Val, src: Val | None) -> None:
        """Join into a temporary value: learning something there is not progress."""
        changed = self.changed
        self.join(dst, src)
        self.changed = changed

    def merged(self, *vals: Val | None) -> Val:
        out = Val()
        for v in vals:
            self.temp(out, v)
        return out

    @staticmethod
    def flat(*vals: Val | None) -> Val:
        out = Val()
        for v in vals:
            for t in v.deep() if v is not None else ():
                out.taints.setdefault(t.key, t)
        return out

    def member(self, obj: Val, name: str, node, context: str) -> Val:
        if name in obj.fields:
            return obj.fields[name]
        if obj.pkg:
            return Val(pkg=obj.pkg)
        if name in ("id", "uid", "exists"):  # doc.id says which record, not what is in it
            return Val()
        found = self.born(name, node, obj.kind or "name", obj.label or context)
        if found:
            # a value that already carries this element keeps its better-known origin
            elements = {f.element for f in found}
            known = [t for t in obj.taints.values() if t.element in elements]
            return Val(known or found)
        if obj.open:
            return obj
        if obj.kind:
            return Val(
                kind=obj.kind, label="form" if name in ("body", "data", "query", "params") else name
            )
        return Val()

    # ------------------------------------------------------------- statements

    def block(self, node, scope: Scope) -> None:
        for c in node.named_children:  # function declarations are hoisted
            d = c.child_by_field_name("declaration") if c.type == "export_statement" else c
            if d is not None and d.type in (
                "function_declaration", "generator_function_declaration",
            ):  # fmt: skip
                self._declare_func(d, scope)
        for c in node.named_children:
            self.stmt(c, scope)

    def _add_func(self, slot: Val, f: Func) -> None:
        if f not in slot.funcs:
            slot.funcs.add(f)
            self.changed = True

    def _declare_func(self, d, scope: Scope) -> None:
        name = d.child_by_field_name("name")
        if name is not None:
            self._add_func(self._slot(scope, self.text(name)), self.func(d, scope, self.text(name)))

    def func(self, node, scope: Scope, name: str = "") -> Func:
        key = (self.m.path, node.id)
        f = self.funcs.get(key)
        if f is None:
            f = Func(node, self.m.path, Scope(scope), name)
            f.scope.func = f
            self.funcs[key] = f
            self._params(f)
        elif name and not f.name:
            f.name = name
        return f

    def _param_nodes(self, f: Func) -> list:
        single = f.node.child_by_field_name("parameter")
        if single is not None:
            return [single]
        params = f.node.child_by_field_name("parameters")
        out = []
        for p in params.named_children if params is not None else []:
            if p.type in ("required_parameter", "optional_parameter"):
                p = p.child_by_field_name("pattern") or p
            if p.type != "comment" and self.text(p) != "this":
                out.append(p)
        return out

    def _params(self, f: Func) -> None:
        """What a parameter's own name says, before any caller is known."""
        for p in self._param_nodes(f):
            target = p.child_by_field_name("left") if p.type == "assignment_pattern" else p
            if target.type == "identifier":
                name = self.text(target)
                v = Val(self.born(name, target, "param"), label=name)
                if name in ("req", "request"):
                    v.kind = "request"
                f.scope.vars[name] = v
            elif target.type == "object_pattern":
                self.bind(target, Val(kind="param"), f.scope)

    def run_func(self, node, scope: Scope, name: str = "") -> Func:
        f = self.func(node, scope, name)
        body = node.child_by_field_name("body")
        if body is None:
            return f
        if body.type == "statement_block":
            self.block(body, f.scope)
        else:
            self.join(f.ret, self.eval(body, f.scope))
        return f

    def stmt(self, n, scope: Scope) -> None:
        t = n.type
        if t in ("lexical_declaration", "variable_declaration"):
            for d in n.named_children:
                if d.type == "variable_declarator":
                    self._declare(d, scope)
        elif t == "expression_statement":
            for c in n.named_children:
                self.eval(c, scope)
        elif t == "return_statement":
            val = self.eval(n.named_children[0], scope) if n.named_children else None
            if scope.func is not None and val is not None:
                self.join(scope.func.ret, val)
        elif t in ("function_declaration", "generator_function_declaration"):
            self._declare_func(n, scope)
            self.run_func(n, scope)
        elif t in ("class_declaration", "abstract_class_declaration"):
            self._class(n, scope)
        elif t == "export_statement":
            self._export(n, scope)
        elif t == "for_in_statement":
            right = self.eval(n.child_by_field_name("right"), scope)
            left, body = n.child_by_field_name("left"), n.child_by_field_name("body")
            if left is not None:
                self.bind(left, right, scope)
            if body is not None:
                self.stmt(body, scope)
        elif t == "statement_block":
            self.block(n, scope)
        elif t in (
            "import_statement", "comment", "interface_declaration", "type_alias_declaration",
        ):  # fmt: skip
            pass
        elif t.endswith(("_statement", "_clause", "_body", "_case", "_default")):
            for c in n.named_children:
                self.stmt(c, scope)
        else:
            self.eval(n, scope)

    def _export(self, n, scope: Scope) -> None:
        d = n.child_by_field_name("declaration")
        if d is not None:
            self.stmt(d, scope)
            name = d.child_by_field_name("name")
            if name is not None and any(c.type == "default" for c in n.children):
                self._alias(scope, "default", self.text(name))
            return
        value = n.child_by_field_name("value")
        if value is not None:
            self.join(self._slot(scope, "default"), self.eval(value, scope))
        elif n.child_by_field_name("source") is None:
            for c in self._walk(n):
                if c.type == "export_specifier" and c.child_by_field_name("alias") is not None:
                    self._alias(
                        scope,
                        self.text(c.child_by_field_name("alias")),
                        self.text(c.child_by_field_name("name")),
                    )

    def _alias(self, scope: Scope, alias: str, name: str) -> None:
        self.join(self._slot(scope, alias), self._slot(scope, name))

    def _class(self, n, scope: Scope) -> None:
        name = n.child_by_field_name("name")
        cls = self._slot(scope, self.text(name)) if name is not None else Val()
        inner = Scope(scope, scope.func)
        inner.vars["this"] = cls
        body = n.child_by_field_name("body")
        for c in body.named_children if body is not None else []:
            prop = c.child_by_field_name("name") or c.child_by_field_name("property")
            key = self.text(prop) if prop is not None else ""
            if c.type == "method_definition":
                f = self.run_func(c, inner, key)
                self._add_func(cls.fields.setdefault(key, Val()), f)
            elif c.type in ("public_field_definition", "field_definition"):
                value = c.child_by_field_name("value")
                if value is not None and key:
                    self.join(cls.fields.setdefault(key, Val()), self.eval(value, inner))

    def _declare(self, d, scope: Scope) -> None:
        name, value = d.child_by_field_name("name"), d.child_by_field_name("value")
        if name is None:
            return
        if value is None:
            self.bind(name, Val(), scope)
            return
        if name.type == "array_pattern" and value.type == "call_expression":
            callee = self.text(value.child_by_field_name("function")).split("<")[0]
            if callee.removeprefix("React.") in (
                "useState", "useLocalStorage", "useSessionStorage",
            ):  # fmt: skip
                self._state(name, value, scope)
                return
        fname = self.text(name) if name.type == "identifier" else ""
        if fname and value.type in ("arrow_function", "function_expression", "function"):
            val = Val()
            val.funcs.add(self.run_func(value, scope, fname))
        else:
            val = self.eval(value, scope)
            if fname and not val.deep():
                val = self._named_result(fname, name, value, val)
        self.bind(name, val, scope)

    def _named_result(self, fname: str, name, value, val: Val) -> Val:
        """`const phone = lookup(id)`: the variable's name says what came back."""
        while value.type in (
            "await_expression", "parenthesized_expression", "as_expression", "non_null_expression",
        ):  # fmt: skip
            value = value.named_children[0]
        if value.type not in ("call_expression", "subscript_expression"):
            return val
        callee = value.child_by_field_name("function")
        called = self.text(callee) if callee is not None else ""
        if _SANITIZER.search(called) or _PREDICATE.match(called.split(".")[-1]):
            return val
        if val.pkg or val.funcs or val.ref:
            return val
        return self.merged(val, Val(self.born(fname, name, "name")))

    def _state(self, pattern, call, scope: Scope) -> None:
        """const [phone, setPhone] = useState(""): what the user types into the form."""
        names = [c for c in pattern.named_children if c.type == "identifier"]
        if not names:
            return
        args = call.child_by_field_name("arguments")
        init = args.named_children[0] if args is not None and args.named_children else None
        state = self._slot(scope, self.text(names[0]))
        state.label = state.label or self.text(names[0])
        if init is not None:
            if init.type == "object":
                self._form_object(init, state)
            self.join(state, self.eval(init, scope))
        if init is None or init.type not in ("true", "false", "number"):
            self.join(state, Val(self.born(self.text(names[0]), names[0], "form")))
        if len(names) > 1:
            setter = self._slot(scope, self.text(names[1]))
            if setter.setter is None:
                setter.setter = state
                self.changed = True

    def _form_object(self, obj, state: Val) -> None:
        for p in obj.named_children:
            if p.type != "pair":
                continue
            key = self.text(p.child_by_field_name("key")).strip("\"'")
            value = p.child_by_field_name("value")
            if value.type in ("true", "false", "number"):
                continue
            slot = state.fields.setdefault(key, Val())
            if value.type == "object":
                self._form_object(value, slot)
            else:
                self.join(slot, Val(self.born(key, p, "form", "form")))

    # ---------------------------------------------------------------- binding

    def bind(self, pattern, val: Val, scope: Scope, step: Step | None = None) -> None:
        t = pattern.type
        if t in ("identifier", "shorthand_property_identifier_pattern"):
            self.join(self._slot(scope, self.text(pattern)), val, step)
        elif t in ("assignment_pattern", "object_assignment_pattern"):
            left, right = pattern.child_by_field_name("left"), pattern.child_by_field_name("right")
            self.bind(left, val, scope, step)
            if right is not None:
                self.bind(left, self.eval(right, scope), scope)
        elif t == "object_pattern":
            for p in pattern.named_children:
                if p.type == "shorthand_property_identifier_pattern":
                    self.bind(p, self.member(val, self.text(p), p, val.label), scope, step)
                elif p.type == "object_assignment_pattern":
                    name = self.text(p.child_by_field_name("left"))
                    self.bind(p, self.member(val, name, p, val.label), scope, step)
                elif p.type == "pair_pattern":
                    key = self.text(p.child_by_field_name("key")).strip("\"'")
                    sub = self.member(val, key, p, val.label)
                    self.bind(p.child_by_field_name("value"), sub, scope, step)
                elif p.type == "rest_pattern" and p.named_children:
                    self.bind(p.named_children[0], val, scope, step)
        elif t == "array_pattern":
            for p in pattern.named_children:
                self.bind(p, val, scope, step)
        elif t == "member_expression":
            target = self.eval(pattern.child_by_field_name("object"), scope)
            if target.pkg is None:
                prop = self.text(pattern.child_by_field_name("property"))
                self.join(target.fields.setdefault(prop, Val()), val, step)
        elif t == "subscript_expression":
            self.join(self.eval(pattern.child_by_field_name("object"), scope), self.flat(val), step)
        elif t in ("required_parameter", "optional_parameter"):
            inner = pattern.child_by_field_name("pattern")
            if inner is not None:
                self.bind(inner, val, scope, step)
        elif t == "rest_pattern" and pattern.named_children:
            self.bind(pattern.named_children[0], val, scope, step)

    def call_func(self, f: Func, args: list[Val], step: Step | None = None) -> Val:
        here = self.m
        self.m = self.modules[f.file]  # patterns are read from the callee's own file
        try:
            for p, a in zip(self._param_nodes(f), args, strict=False):
                self.bind(p, a, f.scope, step)
        finally:
            self.m = here
        return f.ret

    def call_back(self, args: Iterable[Val], *given: Val) -> list[Val]:
        """Call every function among `args` with `given`."""
        return [self.call_func(f, list(given)) for a in args for f in list(a.funcs)]

    # ------------------------------------------------------------ expressions

    def eval(self, n, scope: Scope) -> Val:
        if n is None:
            return Val()
        handler = getattr(self, "x_" + n.type, None)
        if handler is not None:
            return handler(n, scope)
        for c in n.named_children:
            self.eval(c, scope)
        return Val()

    def _clean(self, n, scope):
        for c in n.named_children:
            self.eval(c, scope)
        return Val()

    def _inner(self, n, scope):
        return self.eval(n.named_children[0], scope) if n.named_children else Val()

    x_await_expression = x_parenthesized_expression = x_as_expression = _inner
    x_satisfies_expression = x_non_null_expression = x_jsx_expression = x_spread_element = _inner
    x_unary_expression = x_update_expression = x_jsx_element = x_jsx_fragment = _clean

    def x_identifier(self, n, scope):
        return scope.find(self.text(n)) or Val()

    x_shorthand_property_identifier = x_this = x_identifier

    def x_string(self, n, scope):
        return Val(lit=self.text(n)[1:-1])

    def x_template_string(self, n, scope):
        parts = [
            self.eval(c.named_children[0], scope)
            for c in n.named_children
            if c.type == "template_substitution" and c.named_children
        ]
        out = self.flat(*parts)
        out.lit = self._str(n)
        if out.lit.startswith("${") and parts and parts[0].lit:
            out.lit = parts[0].lit  # `${API_URL}/send`
        return out

    def x_binary_expression(self, n, scope):
        left = self.eval(n.child_by_field_name("left"), scope)
        right = self.eval(n.child_by_field_name("right"), scope)
        op = self.text(n.child_by_field_name("operator"))
        if op in ("||", "??"):
            return self.merged(left, right)
        if op == "&&":
            return right
        if op == "+":
            out = self.flat(left, right)
            out.lit = left.lit
            return out
        return Val()  # a comparison says little about the value

    def x_ternary_expression(self, n, scope):
        self.eval(n.child_by_field_name("condition"), scope)
        return self.merged(
            self.eval(n.child_by_field_name("consequence"), scope),
            self.eval(n.child_by_field_name("alternative"), scope),
        )

    def x_sequence_expression(self, n, scope):
        return [self.eval(c, scope) for c in n.named_children][-1]

    def x_array(self, n, scope):
        return self.merged(*(self.eval(c, scope) for c in n.named_children))

    def x_arrow_function(self, n, scope):
        v = Val()
        v.funcs.add(self.run_func(n, scope))
        return v

    x_function_expression = x_function = x_arrow_function

    def x_object(self, n, scope):
        out = Val()
        for p in n.named_children:
            if p.type == "spread_element":
                self.temp(out, self._inner(p, scope))
            elif p.type == "shorthand_property_identifier":
                self.temp(out.fields.setdefault(self.text(p), Val()), self.x_identifier(p, scope))
            elif p.type == "pair":
                self._pair(out, p, scope)
            elif p.type == "method_definition":
                key = self.text(p.child_by_field_name("name"))
                out.fields.setdefault(key, Val()).funcs.add(self.run_func(p, scope, key))
        return out

    def _pair(self, out: Val, p, scope) -> None:
        key_node, value = p.child_by_field_name("key"), p.child_by_field_name("value")
        v = self.eval(value, scope)
        if key_node.type == "computed_property_name":
            return
        key = self._str(key_node) or self.text(key_node)
        slot = out.fields.setdefault(key, Val())
        self.temp(slot, v)
        # { p_mobile: value }: the key tells us what an unlabelled value is
        if value.type not in ("identifier", "member_expression", "call_expression"):
            return
        if v.deep() or v.funcs or v.pkg or v.lit is not None:
            return
        if value.type == "call_expression":
            called = self.text(value.child_by_field_name("function"))
            if _SANITIZER.search(called) or _PREDICATE.match(called.split(".")[-1]):
                return
        self.temp(slot, Val(self.born(key, p, "name")))

    def x_member_expression(self, n, scope):
        obj_node, prop = n.child_by_field_name("object"), n.child_by_field_name("property")
        obj = self.eval(obj_node, scope)
        name = self.text(prop)
        if name not in obj.fields:
            if name in ("length", "size"):
                return Val()
            if name == "current":
                return obj
        context = "" if obj_node.type == "call_expression" else self.text(obj_node).split(".")[-1]
        return self.member(obj, name, n, context.strip("?!"))

    def x_subscript_expression(self, n, scope):
        obj = self.eval(n.child_by_field_name("object"), scope)
        index = n.child_by_field_name("index")
        name = self._str(index)
        if name:
            return self.member(obj, name, n, obj.label)
        self.eval(index, scope)
        return obj

    def x_assignment_expression(self, n, scope):
        val = self.eval(n.child_by_field_name("right"), scope)
        left = n.child_by_field_name("left")
        if left.type == "identifier":
            name = self.text(left)
            slot = scope.find(name)
            self.join(slot if slot is not None else self._slot(scope, name), val)
        else:
            self.bind(left, val, scope)
        return val

    x_augmented_assignment_expression = x_assignment_expression

    def x_new_expression(self, n, scope):
        ctor = n.child_by_field_name("constructor")
        args = self._args(n, scope)
        cls = self.eval(ctor, scope)
        if cls.pkg:
            return Val(pkg=cls.pkg)
        if _PASS_ARGS.match(self.text(ctor)):
            return self.flat(*args)
        for f in list(cls.fields["constructor"].funcs) if "constructor" in cls.fields else ():
            self.call_func(f, args)
        return cls if cls.fields else Val()

    def x_jsx_opening_element(self, n, scope):
        """Props flow into components: <KycForm user={user} onSave={save} />."""
        tag = n.child_by_field_name("name")
        name = self.text(tag) if tag is not None else ""
        props = Val()
        for a in n.named_children:
            if a.type == "jsx_attribute":
                kids = a.named_children
                value = self.eval(kids[1], scope) if len(kids) > 1 else Val()
                props.fields[self.text(kids[0])] = value
            elif a.type == "jsx_expression":
                self.temp(props, self._inner(a, scope))
        comp = scope.find(name.split(".")[0]) if name[:1].isupper() else None
        for f in list(comp.funcs) if comp is not None else []:
            self.call_func(f, [props], Step(self.m.path, self.line(n), f"<{name}>"))
        return Val()

    x_jsx_self_closing_element = x_jsx_opening_element

    # ------------------------------------------------------------------ calls

    def _args(self, n, scope) -> list[Val]:
        args = n.child_by_field_name("arguments")
        if args is None:
            return []
        if args.type == "template_string":
            return [self.eval(args, scope)]
        return [self.eval(a, scope) for a in args.named_children if a.type != "comment"]

    def x_call_expression(self, n, scope):
        fn = n.child_by_field_name("function")
        if fn is None:
            return self._clean(n, scope)
        name = re.sub(r"\s+|\?(?=\.)|!", "", self.text(fn))
        method = name.rsplit(".", 1)[-1]
        is_member = fn.type == "member_expression"
        recv = self.eval(fn.child_by_field_name("object"), scope) if is_member else Val()
        callee = recv.fields.get(method, Val()) if is_member else self.eval(fn, scope)
        args = self._args(n, scope)

        for known in (self._database_call, self._firebase_call, self._outgoing_call):
            result = known(n, scope, name, method, recv, callee, args)
            if result is not None:
                return result

        if callee.setter is not None and args:  # setProfile(p), setForm(old => ({...old, x}))
            for v in self.call_back(args[:1], callee.setter) or args[:1]:
                self.join(callee.setter, v)
            return Val()
        if callee.funcs:
            step = Step(self.m.path, self.line(n), f"{method}()")
            out = [self.call_func(f, args, step) for f in list(callee.funcs)]
            return Val() if _SANITIZER.search(method) else self.merged(*out)
        if _SANITIZER.search(method) or _PREDICATE.match(method):
            return Val()
        if is_member and method in _CALLBACK_METHODS:
            outs = self.call_back(args, recv, recv)
            if method in ("filter", "find", "sort") or not outs:
                return recv
            return self.merged(*outs)
        if _PASS_ARGS.match(name) or method in ("parse", "safeParse", "parseAsync"):
            return self.merged(*args, *(f.ret for a in args for f in a.funcs))
        form = self._form_call(n, method, recv, args)
        if form is not None:
            return form
        if is_member and method in ("push", "unshift") and args:
            self.join(recv, self.merged(*args))
            return Val()
        if recv.pkg:
            return Val(pkg=recv.pkg)
        if is_member and recv.deep() and method not in ("json", "text"):
            return recv if recv.open or recv.fields else self.flat(recv)
        return recv if is_member and recv.open else Val()

    def _form_call(self, n, method, recv, args) -> Val | None:
        key = args[0].lit if args else None
        if method == "handleSubmit":  # react-hook-form: the callback gets every field
            self.call_back(args, self._form_val())
            return Val()
        if method in ("getValues", "watch") and key is None:
            return self._form_val()
        if method in ("get", "getAll", "watch", "getValues") and key is not None:
            if key in recv.fields:  # formData.get("phone")
                return recv.fields[key]
            return Val(self.born(key, n, "request" if self.m.server else "form", "form"))
        if method in ("append", "set") and key is not None and len(args) > 1:
            self.join(recv.fields.setdefault(key, Val()), args[1])
            return recv
        return None

    def _form_val(self) -> Val:
        form = Val(label="form")
        for name, line in self.m.form_fields.items():
            form.fields[name.split(".")[0]] = Val(
                Taint(e, "form", self.m.path, line, name)
                for e in elements_for(name.split(".")[-1], "form")
            )
        return form

    # The next three recognise calls with a meaning of their own.
    # None means "treat it as an ordinary call".

    def _database_call(self, n, scope, name, method, recv, callee, args) -> Val | None:
        """supabase-js."""
        line = self.line(n)
        if method == "from" and args and args[0].lit and not name.startswith("Array"):
            return Val(ref=("bucket" if name.endswith("storage.from") else "table", args[0].lit))
        kind, target = recv.ref or (None, None)
        if kind == "table":
            if method in _WRITE and args:
                self.report.tables_used[target].add("write")
                symbol = f'from("{target}").{method}()'
                self.sink(self._at(n, "table", target, symbol), args[:1])
                return Val(ref=recv.ref)
            if method == "select":
                self.report.tables_used[target].add("read")
                return self._rows(target, args[0].lit if args else "*", n)
            return recv
        if kind == "bucket" and method in ("upload", "update", "uploadToSignedUrl"):
            self.report.storage_paths.add(target)
            return Val()
        if method == "invoke" and ".functions" in name and args:
            body = args[1].fields.get("body") if len(args) > 1 else None
            if args[0].lit and body is not None:
                step = Step(self.m.path, line, f'invoke("{args[0].lit}")')
                self.join(self.routes[f"fn:{args[0].lit}"], body, step)
            return Val()
        if method in _AUTH_CALLS and ".auth" in name:
            self.sink(self._at(n, "auth", "Supabase Auth", f"auth.{method}()"), args)
            return Val()
        return None

    def _firebase_call(self, n, scope, name, method, recv, callee, args) -> Val | None:
        pkg = callee.pkg or ""
        fb = pkg.startswith(("firebase/", "firebase-admin", "@react-native-firebase"))
        on_coll = recv.ref is not None and recv.ref[0] == "coll"
        if not fb and not on_coll and method not in ("collection", "collectionGroup"):
            return None
        first = args[0].ref if args else None

        if method in ("collection", "collectionGroup", "doc"):
            parent = recv.ref or first
            if parent and parent[0] == "coll":
                return Val(ref=parent)  # a subcollection is filed under its parent
            lit = next((a.lit for a in args if a.lit), None)
            if lit and (fb or method != "doc"):
                return Val(ref=("coll", lit.strip("/").split("/")[0].replace("${", "")))
            return None
        if fb and method in ("query", "withConverter") and first:
            return Val(ref=first)
        if fb and method == "ref" and len(args) > 1 and args[1].lit:
            path = args[1].lit.split("/")[0].replace("${", "")
            return Val(ref=("bucket" if "storage" in pkg else "coll", path))
        if fb and method.startswith("upload") and first:
            self.report.storage_paths.add(first[1])
            return Val()

        if fb and first and method in _FS_WRITE:
            return self._fs_write(n, method, first[1], args[1:2])
        if on_coll and method in ("add", "set", "update", "create"):
            return self._fs_write(n, method, recv.ref[1], args[:1])
        ref = first if fb and method in ("getDoc", "getDocs", "onSnapshot", "get", "onValue") else (
            recv.ref if on_coll and method in ("get", "onSnapshot") else None
        )  # fmt: skip
        if ref:
            snap = self._snapshot(ref[1], n)
            self.call_back(args, snap)
            return snap
        if on_coll:
            return recv  # .where(), .orderBy(), .limit()
        if method in ("createUserWithEmailAndPassword", "updateProfile"):
            self.sink(self._at(n, "auth", "Firebase Auth", f"{method}()"), args)
            return Val()
        return None

    def _fs_write(self, n, method: str, coll: str, data: list[Val]) -> Val:
        fields = self.report.collections.setdefault(coll, {})
        for d in data:
            for k in d.fields:
                fields.setdefault(k, (self.m.path, self.line(n)))
        self.report.tables_used[coll].add("write")
        self.sink(self._at(n, "table", coll, f"{method}({coll})"), data)
        return Val()

    def _outgoing_call(self, n, scope, name, method, recv, callee, args) -> Val | None:
        """Logs, browser storage, other companies, and requests to our own server."""
        parts = name.removeprefix("window.").split(".")
        root, parent = parts[0], (parts[-2] if len(parts) > 1 else "").lower()

        # a logger defined in the project is followed into instead
        is_log = method in _LOG_METHODS and (parent in _LOGGERS or parent.endswith("logger"))
        if is_log and not callee.funcs:
            where = "Server logs" if self.m.server else "Browser console"
            self.sink(self._at(n, "log", where, f"{name}()"), args)
            return Val()
        if parent in ("localstorage", "sessionstorage") and method == "setItem":
            self.sink(self._at(n, "storage", "Browser storage", f"{name}()"), args[1:])
            return Val()

        service = SERVICES.get(recv.pkg or callee.pkg or "")
        if service is None and scope.find(root) is None:
            service = GLOBAL_SERVICES.get(root)
        if service:
            self.sink(self._at(n, "service", service[0], f"{name}()"[-60:], service[1]), args)
            return None  # the result may still matter: a configured client, for example

        if name in ("fetch", "window.fetch", "axios", "$fetch", "ky") or (
            method in _HTTP and (root in ("axios", "ky") or recv.pkg == "axios")
        ):
            return self._http(n, name, args) if args else None

        if method in ("json", "formData", "text") and recv.kind == "request":
            body = Val(kind="request", label="form")
            if self.m.route in self.routes:
                self.temp(body, self.routes[self.m.route])
            return body
        return None

    def _http(self, n, name, args) -> Val:
        url = args[0].lit
        if url is None and "url" in args[0].fields:
            url = args[0].fields["url"].lit
        route = None
        if url and url.startswith("/"):  # our own server: follow the request there
            route = url.split("?")[0].rstrip("/")
        elif url and "/functions/v1/" in url:
            route = "fn:" + re.split(r"[/?]", url.split("/functions/v1/")[1])[0]
        if route:
            if len(args) > 1:
                body = args[1].fields.get("body", args[1])
                self.join(self.routes[route], body, Step(self.m.path, self.line(n), name + "()"))
            return Val()
        host = host_of(url)
        if host in ("localhost", "127.0.0.1"):
            return Val()
        company, category = next(
            (v for k, v in HOSTS.items() if host and (host == k or host.endswith("." + k))),
            (host or "another server", "outside service"),
        )
        sink = self._at(n, "service", company, f"{name}({host or '…'})", category)
        sink = replace(
            sink,
            insecure=bool(url and url.lower().startswith("http://")),
            in_url=bool(args[0].taints),
        )
        self.sink(sink, args)
        return Val()

    def _rows(self, table: str, select: str | None, n) -> Val:
        """What `select()` brings back, using the real columns when we have the schema."""
        columns = self.schema.get(table)
        select = select or "*"
        plain = re.sub(r"[\w:!]+\s*\([^)]*\)", "", select)
        wanted = {c.split(":")[-1].strip() for c in plain.split(",")} - {""}
        everything = "*" in wanted or "${" in select
        names = columns if columns is not None else sorted(wanted - {"*"})
        row = Val(kind="db", label=table)
        for c in names:
            if everything or c in wanted:
                taints = self.born(c, n, "db", table, f"{table}.{c}")
                if taints:
                    row.fields[c] = Val(taints)
        for embedded, inner in re.findall(r"(\w+)(?:!\w+)*\s*\(([^()]*)\)", select):
            row.fields[embedded] = self._rows(embedded, inner, n).fields["data"]
        out = Val(open=True)
        out.fields = {"data": row, "error": Val(), "count": Val()}
        return out

    def _snapshot(self, coll: str, n) -> Val:
        snap = Val(kind="db", open=True, label=coll)
        for k in self.report.collections.get(coll, {}):
            taints = self.born(k, n, "db", coll, f"{coll}.{k}")
            if taints:
                snap.fields[k] = Val(taints)
        return snap

    # ------------------------------------------------------------------ sinks

    def _at(self, n, kind: str, target: str, symbol: str, category: str = "") -> Sink:
        return Sink(kind, target, self.m.path, self.line(n), symbol, category, server=self.m.server)

    def sink(self, sink: Sink, vals: Iterable[Val | None]) -> None:
        """Personal data arrived here. Keep the best-known origin for each element."""

        def quality(t: Taint):
            return KIND_RANK[t.kind], -len(t.steps)

        for v in vals:
            for t in v.deep() if v is not None else ():
                key = (sink, t.element)
                best = self.sinks.get(key)
                if best is None or quality(t) < quality(best):
                    self.sinks[key] = t


def analyse(
    root: str | Path,
    schema: dict[str, list[str]] | None = None,
    on_file: Callable[[str], None] | None = None,
) -> FlowReport:
    """Every place personal data ends up in the JavaScript/TypeScript project at `root`."""
    return Project(Path(root), schema).run(on_file)
