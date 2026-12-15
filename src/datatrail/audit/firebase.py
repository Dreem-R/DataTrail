"""Work out who can read a Firebase database from its security rules.

Parses `firestore.rules` / `storage.rules` and evaluates them the way Firebase does,
for three people: a stranger (not signed in), a member (signed in, but the document
belongs to someone else) and the owner. Answers are three-valued: when a rule depends
on something only the live database knows (`get(...)`, an unknown field) the answer is
UNKNOWN, and DataTrail says so instead of guessing.

This is our own simulator, not Google's emulator. It covers the parts of the language
that access decisions are made of.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from dataclasses import dataclass, field

from datatrail.audit.hints import elements_for

ME, OTHER = "uid-of-the-visitor", "uid-of-someone-else"
OPS = ("get", "list", "create", "update", "delete")
METHODS = {"read": ("get", "list"), "write": ("create", "update", "delete")}


class _Unknown:
    def __repr__(self):
        return "UNKNOWN"


UNKNOWN = _Unknown()


class RuleError(Exception):
    """Evaluating this raises in Firebase, which counts as a refusal."""


# ------------------------------------------------------------------ expressions

_TOKEN = re.compile(
    r"""\s*(?:
      (?P<num>\d+(?:\.\d+)?) | (?P<str>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*") |
      (?P<name>[A-Za-z_$][\w$]*) | (?P<op>==|!=|<=|>=|&&|\|\||[-+*/%<>!?:.,()\[\]{}])
    )""",
    re.X,
)


def _tokens(src: str) -> list[tuple[str, str]]:
    out, i = [], 0
    src = src.strip()
    while i < len(src):
        if src[i:].lstrip()[:1] == "/" and out and out[-1][1] in ("(", ","):  # a document path
            i += len(src[i:]) - len(src[i:].lstrip())
            depth = 0
            start = i
            while i < len(src) and not (depth == 0 and src[i] in ",)"):
                depth += {"(": 1, ")": -1}.get(src[i], 0)
                i += 1
            out.append(("path", src[start:i]))
            continue
        m = _TOKEN.match(src, i)
        if not m or m.end() == i:
            raise ValueError(f"cannot read rule near: {src[i : i + 30]!r}")
        out.append((m.lastgroup, m[m.lastgroup]))
        i = m.end()
    return out


class _Parser:
    """Precedence climbing. Produces nested tuples."""

    LEVELS = (("||",), ("&&",), ("==", "!=", "<", ">", "<=", ">=", "in", "is"), ("+", "-"),
              ("*", "/", "%"))  # fmt: skip

    def __init__(self, src: str):
        self.t, self.i = _tokens(src), 0

    def peek(self) -> str:
        return self.t[self.i][1] if self.i < len(self.t) else ""

    def next(self):
        tok = self.t[self.i] if self.i < len(self.t) else ("end", "")
        self.i += 1
        return tok

    def expect(self, text: str):
        if self.next()[1] != text:
            raise ValueError(f"expected {text!r} in rule")

    def parse(self):
        node = self.ternary()
        if self.i < len(self.t):
            raise ValueError(f"unexpected {self.peek()!r} in rule")
        return node

    def ternary(self):
        cond = self.binary(0)
        if self.peek() != "?":
            return cond
        self.next()
        yes = self.ternary()
        self.expect(":")
        return ("if", cond, yes, self.ternary())

    def binary(self, level: int):
        if level == len(self.LEVELS):
            return self.unary()
        left = self.binary(level + 1)
        while self.peek() in self.LEVELS[level]:
            op = self.next()[1]
            left = (op, left, self.binary(level + 1))
        return left

    def unary(self):
        if self.peek() in ("!", "-"):
            return ("not" if self.next()[1] == "!" else "neg", self.unary())
        node = self.primary()
        while self.peek() in (".", "[", "("):
            op = self.next()[1]
            if op == ".":
                node = ("member", node, self.next()[1])
            elif op == "[":
                index = self.ternary()
                if self.peek() == ":":
                    self.next()
                    self.ternary()
                    node = ("unknown",)
                else:
                    node = ("index", node, index)
                self.expect("]")
            else:
                node = ("call", node, self.items(")"))
        return node

    def items(self, end: str) -> list:
        out = []
        while self.peek() != end:
            out.append(self.ternary())
            if self.peek() == ",":
                self.next()
        self.expect(end)
        return out

    def primary(self):
        kind, text = self.next()
        if kind == "num":
            return ("lit", float(text))
        if kind == "str":
            return ("lit", text[1:-1])
        if kind == "path":
            return ("unknown",)
        if text == "(":
            node = self.ternary()
            self.expect(")")
            return node
        if text == "[":
            return ("list", self.items("]"))
        if text == "{":
            while self.next()[1] not in ("}", ""):
                pass
            return ("unknown",)
        if kind == "name":
            if text in ("true", "false", "null"):
                return ("lit", {"true": True, "false": False, "null": None}[text])
            return ("name", text)
        raise ValueError(f"unexpected {text!r} in rule")


@dataclass
class Function:
    name: str
    params: list[str]
    lets: list[tuple[str, str]]
    body: str


def evaluate(node, env: dict, functions: dict[str, Function], depth: int = 0):
    """The value of a parsed rule expression, UNKNOWN, or RuleError."""
    if depth > 40:
        return UNKNOWN

    def ev(n):
        return evaluate(n, env, functions, depth + 1)

    op = node[0]
    if op == "lit":
        return node[1]
    if op == "unknown":
        return UNKNOWN
    if op == "list":
        return [ev(n) for n in node[1]]
    if op == "name":
        if node[1] not in env:
            return UNKNOWN
        return env[node[1]]
    if op in ("||", "&&"):
        stop = op == "||"  # the value that decides on its own
        seen_unknown, error = False, None
        for side in node[1:]:
            try:
                v = ev(side)
            except RuleError as exc:
                error = exc
                continue
            if v is UNKNOWN:
                seen_unknown = True
            elif bool(v) is stop:
                return stop
        if seen_unknown:
            return UNKNOWN
        if error is not None:
            raise error
        return not stop
    if op == "not":
        v = ev(node[1])
        return UNKNOWN if v is UNKNOWN else not v
    if op == "if":
        cond = ev(node[1])
        return UNKNOWN if cond is UNKNOWN else ev(node[2] if cond else node[3])
    if op == "member":
        return _member(ev(node[1]), node[2])
    if op == "index":
        obj, key = ev(node[1]), ev(node[2])
        return _member(obj, key) if isinstance(key, str) else UNKNOWN
    if op == "call":
        return _call(node, env, functions, depth, ev)
    if op == "neg":
        return UNKNOWN
    left, right = ev(node[1]), ev(node[2])
    if left is UNKNOWN or right is UNKNOWN or op == "is":
        return UNKNOWN
    if op == "==":
        return left == right
    if op == "!=":
        return left != right
    if op == "in":
        if isinstance(right, (list, dict)):
            return UNKNOWN if isinstance(right, list) and UNKNOWN in right else left in right
        return UNKNOWN
    if op in ("<", ">", "<=", ">="):
        try:
            return {"<": left < right, ">": left > right, "<=": left <= right,
                    ">=": left >= right}[op]  # fmt: skip
        except TypeError as exc:
            raise RuleError(str(exc)) from exc
    return UNKNOWN  # arithmetic


class Data(dict):
    """Document fields we only know by name."""


def _member(obj, name: str):
    if obj is UNKNOWN:
        return UNKNOWN
    if obj is None:
        raise RuleError(f"null has no {name}")
    if isinstance(obj, Data):
        return obj.get(name, UNKNOWN)
    if isinstance(obj, dict):
        if name not in obj:
            raise RuleError(f"no property {name}")
        return obj[name]
    return UNKNOWN


def _call(node, env, functions, depth, ev):
    target, args = node[1], node[2]
    if target[0] == "name":
        f = functions.get(target[1])
        if f is None or len(args) != len(f.params):
            return UNKNOWN  # get(), exists(), debug(), int(), ...
        inner = {**env, **dict(zip(f.params, (ev(a) for a in args), strict=True))}
        for name, src in f.lets:
            try:
                inner[name] = evaluate(_Parser(src).parse(), inner, functions, depth + 1)
            except RuleError:
                inner[name] = UNKNOWN
        return evaluate(_Parser(f.body).parse(), inner, functions, depth + 1)
    if target[0] == "member" and target[1] == ("name", "timestamp"):
        values = [ev(a) for a in args]
        if target[2] == "date" and len(values) == 3 and UNKNOWN not in values:
            return dt.datetime(*(int(v) for v in values), tzinfo=dt.UTC).timestamp()
    if target[0] == "member":
        ev(target[1])  # null.size() is an error
    return UNKNOWN


# ------------------------------------------------------------------- rules file


@dataclass
class Allow:
    path: str  # full match path
    methods: tuple[str, ...]
    condition: str
    start: int  # span in the source text
    end: int
    line: int
    functions: dict[str, Function]

    @property
    def ops(self) -> set[str]:
        return {op for m in self.methods for op in METHODS.get(m, (m,))}


@dataclass
class Rules:
    text: str
    file: str
    allows: list[Allow] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def prefix(self) -> str:
        return "/b/bucket/o" if "firebase.storage" in self.text else "/databases/db/documents"


_PATH = r"(?:/(?:\{\s*\w+\s*(?:=\s*\*\*)?\s*\}|[\w.()$-]+))+"


def parse_rules(text: str, file: str) -> Rules:
    rules = Rules(text, file)
    # blank out comments, keeping every offset and line number
    src = re.sub(r"//[^\n]*|/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m[0]), text, flags=re.S)

    def block_end(i: int) -> int:
        depth = 1
        while i < len(src) and depth:
            depth += {"{": 1, "}": -1}.get(src[i], 0)
            i += 1
        return i

    head = re.compile(
        rf"\s*(?:(?P<service>service\s+[\w.]+)\s*\{{|match\s+(?P<match>{_PATH})\s*\{{|"
        r"function\s+(?P<fn>\w+)\s*\((?P<params>[^)]*)\)\s*\{|"
        r"allow\s+(?P<allow>[\w,\s]+?)\s*(?::\s*if\s+(?P<cond>[^;]+?))?\s*;|[^\s])",
        re.S,
    )

    def walk(i: int, end: int, path: str, functions: dict[str, Function]) -> None:
        functions = dict(functions)
        pending = []
        while i < end:
            m = head.match(src, i)
            if m is None:
                break
            i = m.end()
            if m["service"]:
                walk(i, block_end(i) - 1, path, functions)
                i = block_end(i)
            elif m["match"]:
                pending.append((i, block_end(i) - 1, path + re.sub(r"\s", "", m["match"])))
                i = block_end(i)
            elif m["fn"]:
                stop = block_end(i)
                body = src[i : stop - 1]
                ret = re.search(r"return\s+(.+?)\s*;?\s*$", body, re.S)
                lets = re.findall(r"let\s+(\w+)\s*=\s*([^;]+);", body)
                params = [p.strip() for p in m["params"].split(",") if p.strip()]
                functions[m["fn"]] = Function(m["fn"], params, lets, ret[1] if ret else "false")
                i = stop
            elif m["allow"]:
                methods = tuple(x.strip() for x in m["allow"].split(","))
                start = m.start() + len(m[0]) - len(m[0].lstrip())
                rules.allows.append(Allow(
                    path, methods, (m["cond"] or "true").strip(), start, m.end(),
                    src.count("\n", 0, start) + 1, functions,
                ))  # fmt: skip
        for start, stop, full in pending:  # functions may be declared after a match
            walk(start, stop, full, functions)

    walk(0, len(src), "", {})
    return rules


def _bind(pattern: str, path: str) -> dict[str, str] | None:
    """Wildcard values if `pattern` covers `path`, else None."""
    want, have = pattern.strip("/").split("/"), path.strip("/").split("/")
    out: dict[str, str] = {}
    for i, part in enumerate(want):
        deep = re.fullmatch(r"\{(\w+)=\*\*\}", part)
        if deep:
            out[deep[1]] = "/".join(have[i:])
            return out if len(want) == i + 1 else None
        if i >= len(have):
            return None
        one = re.fullmatch(r"\{(\w+)\}", part)
        if one:
            out[one[1]] = have[i]
        elif part != have[i]:
            return None
    return out if len(want) == len(have) else None


@dataclass
class Access:
    """What one collection (or storage folder) lets each visitor do."""

    name: str
    stranger: dict[str, object]
    member: dict[str, object]
    owner: dict[str, object]
    because: dict[str, list[Allow]]  # visitor -> the allow lines that let them in

    def can(self, who: str, *ops: str) -> bool:
        return any(getattr(self, who)[op] is True for op in ops)

    def unsure(self) -> bool:
        return any(v is UNKNOWN for who in (self.stranger, self.member) for v in who.values())


_OWNERISH = re.compile(r"(uid|id|by|owner|user|author)$", re.I)


def simulate(rules: Rules, name: str, fields: dict[str, object] | None = None) -> Access:
    """Try every operation on somebody else's document in `name`."""
    path = f"{rules.prefix}/{name}/{OTHER}"
    data = Data({f: OTHER if _OWNERISH.search(f) else UNKNOWN for f in fields or {}})
    now = dt.datetime.now(dt.UTC).timestamp()
    out: dict[str, dict] = {}
    because: dict[str, list[Allow]] = {"stranger": [], "member": [], "owner": []}
    for who, uid in (("stranger", None), ("member", ME), ("owner", OTHER)):
        token = {"email": "visitor@example.com", "email_verified": True, "sub": uid,
                 "firebase": UNKNOWN}  # fmt: skip
        auth = {"uid": uid, "token": token} if uid else None
        request = {"auth": auth, "time": now, "resource": {"data": data}, "method": UNKNOWN,
                   "query": UNKNOWN, "path": UNKNOWN, "params": UNKNOWN}  # fmt: skip
        answer: dict[str, object] = dict.fromkeys(OPS, False)
        for allow in rules.allows:
            if rules.prefix.startswith("/b/"):  # files are often one folder deeper
                wild = _bind(allow.path, path) or _bind(allow.path, path + "/file")
            else:
                wild = _bind(allow.path, path)
            if wild is None:
                continue
            env = {"request": request, "resource": {"data": data, "id": OTHER}, **wild}
            try:
                value = evaluate(_Parser(allow.condition).parse(), env, allow.functions)
            except RuleError:
                value = False
            except ValueError as exc:
                value = UNKNOWN
                if str(exc) not in rules.errors:
                    rules.errors.append(str(exc))
            if value is not UNKNOWN:
                value = bool(value)
            if value is True and allow.ops & set(OPS):
                because[who].append(allow)
            for op in allow.ops & set(OPS):
                if answer[op] is not True and value is not False:
                    answer[op] = value
        out[who] = answer
    return Access(name, out["stranger"], out["member"], out["owner"], because)


def collections_in(rules: Rules) -> set[str]:
    """Top-level collections or folders the rules mention by name."""
    out = set()
    for allow in rules.allows:
        rest = re.sub(r"^/(databases/[^/]+/documents|b/[^/]+/o)/?", "", allow.path)
        first = rest.split("/")[0]
        if first and not first.startswith("{"):
            out.add(first)
    return out


def owner_field(fields: dict | None) -> str | None:
    best = ("userId", "uid", "ownerId", "parentId", "createdBy", "authorId", "customerId")
    for name in best:
        if name in (fields or {}):
            return name
    return next((f for f in fields or {} if re.search(r"(Uid|_uid|user_?id)$", f, re.I)), None)


def fix_rules(rules: Rules, targets: dict[str, dict | None]) -> str:
    """The rules file with every over-generous line for `targets` limited to the owner."""
    edits: dict[int, tuple[Allow, str]] = {}
    for name, fields in targets.items():
        access = simulate(rules, name, fields)
        for allow in {
            a.start: a for w in ("stranger", "member") for a in access.because[w]
        }.values():
            last = allow.path.rstrip("/").split("/")[-1]
            wild = re.fullmatch(r"\{(\w*(?:uid|user_?id))\}", last, re.I)
            column = owner_field(fields)
            signed_in = "request.auth != null && request.auth.uid == "
            indent = " " * (allow.start - rules.text.rfind("\n", 0, allow.start) - 1)
            if wild:
                new = f"allow {', '.join(allow.methods)}: if {signed_in}{wild[1]};"
            elif column:
                old_ops = allow.ops
                rest = [m for m in ("read", "update", "delete") if m in old_ops or (
                    m == "read" and "get" in old_ops)]  # fmt: skip
                lines = []
                if rest:
                    lines.append(f"allow {', '.join(rest)}: if {signed_in}resource.data.{column};")
                if "create" in old_ops:
                    lines.append(f"allow create: if {signed_in}request.resource.data.{column};")
                new = f"\n{indent}".join(lines)
            else:
                new = (
                    f"allow {', '.join(allow.methods)}: if false; "
                    "// only your server (Admin SDK) until rows have an owner"
                )
            edits[allow.start] = (allow, new)
    text = rules.text
    for _, (allow, new) in sorted(edits.items(), reverse=True):
        text = text[: allow.start] + new + text[allow.end :]
    return text


# ------------------------------------------------------------ realtime database


def realtime_access(text: str) -> dict[str, str]:
    """Realtime Database rules: path -> "stranger" or "member" for each open path."""
    try:
        tree = json.loads(re.sub(r"^\s*//[^\n]*|/\*.*?\*/", "", text, flags=re.M | re.S))["rules"]
    except (ValueError, KeyError, TypeError):
        return {}
    out: dict[str, str] = {}

    def walk(node: dict, path: str) -> None:
        rule = node.get(".read")
        said = str(rule).strip().lower() if rule is not None else ""
        if said == "true":
            out[path or "/"] = "stranger"
            return  # access granted here covers everything below
        if re.fullmatch(r"auth\s*!==?\s*null|auth\.uid\s*!==?\s*null", said):
            out[path or "/"] = "member"
            return
        for key, child in node.items():
            if isinstance(child, dict):
                walk(child, f"{path}/{key}")

    if isinstance(tree, dict):
        walk(tree, "")
    return out


def field_elements(name: str, fields: dict | None) -> dict[str, tuple]:
    """field -> elements, for a collection we have seen the app write to."""
    found = {f: elements_for(f, name) for f in fields or {}}
    return {f: e for f, e in found.items() if e}
