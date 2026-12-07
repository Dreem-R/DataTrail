"""Find request fields read by Express handlers: the sources of the taint engine.

Week 0 spike (ROADMAP section 1): parse Express routes with tree-sitter and list
every `req.body.*` / `req.query.*` access; `req.params.*` is tracked too
(SCRUM-17). Handled shapes:

    req.body.email                       member access, any depth (req.body.user.name)
    req.body?.email, req.body["email"]   optional chaining, string subscripts
    const { email, phone: mob } = req.body
    const { body: { email } } = req      destructuring, also in the handler's parameters
    const body = req.body; body.email    one level of aliasing inside the handler
    prisma.user.create({ data: req.body })   whole-object use, reported with field None

A function counts as a handler when it is passed to a route call such as
`router.post(path, ..., fn)`, or when its first parameter is named `req` or
`request` (controllers exported from another file). Interprocedural flow is
ROADMAP W9-12; this module only reports where request data enters the code.
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from datatrail.scanner.code.parser import ParsedFile, iter_source_files, parse_file

# Route parameters (/users/:id) are client input too, so they are tracked by default.
DEFAULT_SOURCES = frozenset({"body", "query", "params"})
KNOWN_SOURCES = frozenset({"body", "query", "params", "headers", "cookies"})

ROUTE_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "del", "all", "use", "options", "head"}
)
REQUEST_PARAM_NAMES = frozenset({"req", "request"})
FUNCTION_TYPES = frozenset(
    {
        "arrow_function",
        "function_expression",
        "function_declaration",
        "function",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)


@dataclass(frozen=True, order=True)
class RequestField:
    """One place where a handler reads data sent by the client."""

    file: str
    line: int  # 1-based
    column: int  # 1-based
    source: str  # body | query | params | headers | cookies
    field: str | None  # dotted path below the source, None for the whole object
    symbol: str  # as written, e.g. "req.body.email" or "{ email } = req.body"
    route: str | None = None  # e.g. "POST /users", when the handler is passed to a route call

    @property
    def leaf(self) -> str | None:
        """Last segment of the field path: the name that carries the meaning."""
        return self.field.rsplit(".", 1)[-1] if self.field else None


@dataclass(frozen=True)
class _Handler:
    node: object
    request: str | None  # name of the request parameter, None if it is destructured
    request_pattern: object | None  # object_pattern used as the request parameter
    route: str | None


# ---------------------------------------------------------------- helpers


def _params(fn) -> list:
    """Parameter patterns of a function node, with TypeScript wrappers removed."""
    single = fn.child_by_field_name("parameter")  # `req => ...`
    if single is not None:
        return [single]
    params = fn.child_by_field_name("parameters")
    if params is None:
        return []
    out = []
    for p in params.named_children:
        if p.type in ("required_parameter", "optional_parameter"):
            p = p.child_by_field_name("pattern") or p
        if p.type == "assignment_pattern":  # (req = defaultReq) => ...
            p = p.child_by_field_name("left") or p
        if p.type != "comment":
            out.append(p)
    return out


def _string_value(parsed: ParsedFile, node) -> str | None:
    if node is None:
        return None
    if node.type == "string":
        return parsed.text(node)[1:-1]
    if node.type == "template_string" and not any(
        c.type == "template_substitution" for c in node.named_children
    ):
        return parsed.text(node)[1:-1]
    return None


def _property_name(parsed: ParsedFile, node) -> str | None:
    """Static name of a member/subscript property, or None if it is computed."""
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return parsed.text(prop) if prop is not None else None
    if node.type == "subscript_expression":
        return _string_value(parsed, node.child_by_field_name("index"))
    return None


def _object(node):
    return node.child_by_field_name("object")


def _route_label(parsed: ParsedFile, call) -> str | None:
    """`router.post('/users', fn)` -> "POST /users"; None if this is not a route call."""
    callee = call.child_by_field_name("function")
    if callee is None or callee.type != "member_expression":
        return None
    method = _property_name(parsed, callee)
    if method not in ROUTE_METHODS:
        return None
    args = call.child_by_field_name("arguments")
    path = _string_value(parsed, args.named_children[0]) if args and args.named_children else None
    if path is None:
        # router.route('/users').post(fn): the path sits on the inner call.
        inner = _object(callee)
        if inner is not None and inner.type == "call_expression":
            inner_callee = inner.child_by_field_name("function")
            if inner_callee is not None and _property_name(parsed, inner_callee) == "route":
                inner_args = inner.child_by_field_name("arguments")
                if inner_args and inner_args.named_children:
                    path = _string_value(parsed, inner_args.named_children[0])
    label = method.upper()
    return f"{label} {path}" if path else label


def _handler_for(parsed: ParsedFile, fn) -> _Handler | None:
    params = _params(fn)
    if not params:
        return None

    route = None
    parent = fn.parent
    if (
        parent is not None
        and parent.type == "arguments"
        and parent.parent is not None
        and parent.parent.type == "call_expression"
    ):
        route = _route_label(parsed, parent.parent)

    # Express error middleware is (err, req, res, next).
    req = params[1] if route and len(params) == 4 else params[0]
    if req.type == "identifier":
        name = parsed.text(req)
        if route or name in REQUEST_PARAM_NAMES:
            return _Handler(fn, name, None, route)
    elif req.type == "object_pattern" and route:
        return _Handler(fn, None, req, route)
    return None


def _binds(parsed: ParsedFile, fn, name: str) -> bool:
    """True if a nested function declares a parameter that shadows `name`."""
    return any(p.type == "identifier" and parsed.text(p) == name for p in _params(fn))


def _pattern_fields(parsed: ParsedFile, pattern, prefix: str = "") -> Iterator[tuple[str, object]]:
    """Dotted key paths bound by an object pattern: `{ a, b: { c } }` -> a, b.c."""
    for child in pattern.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            yield prefix + parsed.text(child), child
        elif child.type == "object_assignment_pattern":  # { a = 1 }
            left = child.child_by_field_name("left")
            if left is not None:
                yield prefix + parsed.text(left), left
        elif child.type == "pair_pattern":  # { a: alias } or { a: { nested } }
            key = child.child_by_field_name("key")
            value = child.child_by_field_name("value")
            if key is None:
                continue
            name = _string_value(parsed, key) or parsed.text(key)
            if value is not None and value.type == "assignment_pattern":
                value = value.child_by_field_name("left") or value
            if value is not None and value.type == "object_pattern":
                yield from _pattern_fields(parsed, value, f"{prefix}{name}.")
            else:
                yield prefix + name, key
        elif child.type == "rest_pattern":  # { ...rest } keeps every other field
            yield prefix.rstrip(".") or "", child


def _bound_name(parsed: ParsedFile, node) -> str | None:
    """Local variable a destructured field is bound to: `{ phone: mobile }` -> mobile."""
    parent = node.parent
    if parent is not None and parent.type == "pair_pattern":
        value = parent.child_by_field_name("value")
        if value is not None and value.type == "assignment_pattern":
            value = value.child_by_field_name("left")
        return parsed.text(value) if value is not None and value.type == "identifier" else None
    if node.type in ("shorthand_property_identifier_pattern", "identifier"):
        return parsed.text(node)
    if node.type == "rest_pattern":
        inner = node.named_children[0] if node.named_children else None
        return parsed.text(inner) if inner is not None and inner.type == "identifier" else None
    return None


@dataclass(frozen=True)
class FieldFacts:
    """Request-field reads plus what the flow linker needs: where each read sits in
    the file, and which local variables hold a field inside which handler."""

    fields: list[RequestField]
    reads: list[tuple[int, RequestField]] = field(default_factory=list)  # (start byte, read)
    bindings: list[tuple[int, int, str, RequestField]] = field(
        default_factory=list
    )  # (handler start byte, handler end byte, local name, read)


# ---------------------------------------------------------------- extraction


class _Extractor:
    def __init__(self, parsed: ParsedFile, rel_path: str, sources: frozenset[str]):
        self.parsed = parsed
        self.file = rel_path
        self.sources = sources
        self.found: dict[tuple, RequestField] = {}
        self.reads: list[tuple[int, RequestField]] = []
        self.bindings: list[tuple[int, int, str, RequestField]] = []
        self.scope = None  # the handler being scanned

    def add(
        self, node, source: str, field: str | None, symbol: str, route: str | None
    ) -> RequestField:
        line, col = node.start_point
        key = (line, col, source, field)
        if key not in self.found:
            self.found[key] = RequestField(
                self.file, line + 1, col + 1, source, field or None, symbol, route
            )
            self.reads.append((node.start_byte, self.found[key]))
        return self.found[key]

    def bind(self, name: str | None, read: RequestField) -> None:
        if name and self.scope is not None:
            self.bindings.append((self.scope.start_byte, self.scope.end_byte, name, read))

    def run(self) -> FieldFacts:
        for fn in self._functions(self.parsed.root):
            handler = _handler_for(self.parsed, fn)
            if handler is not None:
                self.scope = handler.node
                self._scan_handler(handler)
        return FieldFacts(sorted(self.found.values()), self.reads, self.bindings)

    def _functions(self, node) -> Iterator:
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in FUNCTION_TYPES:
                yield n
            stack.extend(reversed(n.named_children))

    def _walk(self, node, shadowed: str | None) -> Iterator:
        """Nodes inside `node`, skipping nested functions that rebind the request name."""
        stack = list(reversed(node.named_children))
        while stack:
            n = stack.pop()
            if n.type in FUNCTION_TYPES and shadowed and _binds(self.parsed, n, shadowed):
                continue
            yield n
            stack.extend(reversed(n.named_children))

    # A handler whose request parameter is destructured: ({ body: { email } }, res) => ...
    def _scan_request_pattern(self, pattern, route: str | None, symbol_tail: str) -> None:
        text = self.parsed.text
        for child in pattern.named_children:
            if child.type == "shorthand_property_identifier_pattern":
                src = text(child)
                if src in self.sources:
                    read = self.add(child, src, None, f"{{ {src} }}{symbol_tail}", route)
                    self.bind(src, read)
            elif child.type == "pair_pattern":
                key = child.child_by_field_name("key")
                value = child.child_by_field_name("value")
                src = text(key) if key is not None else None
                if src not in self.sources or value is None:
                    continue
                if value.type == "object_pattern":
                    for path, node in _pattern_fields(self.parsed, value):
                        sym = f"{{ {src}: {{ {path or '...'} }} }}{symbol_tail}"
                        self.bind(
                            _bound_name(self.parsed, node), self.add(node, src, path, sym, route)
                        )
                else:
                    read = self.add(key, src, None, f"{{ {src} }}{symbol_tail}", route)
                    self.bind(_bound_name(self.parsed, key), read)

    def _scan_handler(self, h: _Handler) -> None:
        body = h.node.child_by_field_name("body")
        if h.request_pattern is not None:
            self._scan_request_pattern(h.request_pattern, h.route, " = req")
            return
        if body is None or h.request is None:
            return

        req = h.request
        aliases: dict[str, str] = {}  # local name -> source, from `const b = req.body`
        nodes = list(self._walk(body, req))

        for n in nodes:
            if n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                if name is None or value is None:
                    continue
                if name.type == "identifier" and self._source_of(value, req):
                    aliases[self.parsed.text(name)] = self._source_of(value, req)
                elif (
                    name.type == "object_pattern"
                    and value.type == "identifier"
                    and self.parsed.text(value) == req  # const { body: { email } } = req
                ):
                    self._scan_request_pattern(name, h.route, f" = {req}")

        for n in nodes:
            src = self._source_of(n, req, aliases)
            if src is not None:
                self._report_use(n, src, req, h.route)

    def _source_of(self, node, req: str, aliases: dict[str, str] | None = None) -> str | None:
        """`req.body` -> "body"; an alias identifier -> its source; else None."""
        if node.type in ("member_expression", "subscript_expression"):
            obj = _object(node)
            if obj is not None and obj.type == "identifier" and self.parsed.text(obj) == req:
                name = _property_name(self.parsed, node)
                if name in self.sources:
                    return name
        elif node.type == "identifier" and aliases:
            return aliases.get(self.parsed.text(node))
        return None

    def _report_use(self, node, source: str, req: str, route: str | None) -> None:
        text = self.parsed.text
        parent = node.parent

        # Skip the alias declaration itself: `const body = req.body` is not a read of a field.
        if node.type == "identifier" and parent is not None:
            if parent.type == "variable_declarator" and parent.child_by_field_name("name") == node:
                return
            if (
                parent.type in ("member_expression", "subscript_expression")
                and _object(parent) != node
            ):
                return  # `foo.body` where body is a property name, not our alias

        # Walk up `.a.b["c"]` to the longest static path.
        path: list[str] = []
        top = node
        while (
            top.parent is not None
            and top.parent.type in ("member_expression", "subscript_expression")
            and _object(top.parent) == top
        ):
            name = _property_name(self.parsed, top.parent)
            if name is None:  # computed key: req.body[key]
                break
            path.append(name)
            top = top.parent
        # A trailing method call is not a field: req.body.items.map(...) -> items
        if (
            path
            and top.parent is not None
            and top.parent.type == "call_expression"
            and top.parent.child_by_field_name("function") == top
        ):
            path.pop()
            top = _object(top)

        if path:
            read = self.add(node, source, ".".join(path), text(top), route)
            holder = top.parent  # const pan = req.query.pan
            if holder is not None and holder.type == "variable_declarator":
                name = holder.child_by_field_name("name")
                if holder.child_by_field_name("value") == top and name.type == "identifier":
                    self.bind(text(name), read)
            return

        # Destructuring the source: const { email, phone: mob } = req.body
        holder = top.parent
        pattern = None
        if holder is None:
            pass
        elif holder.type == "variable_declarator" and holder.child_by_field_name("value") == top:
            pattern = holder.child_by_field_name("name")
        elif holder.type == "assignment_expression" and holder.child_by_field_name("right") == top:
            pattern = holder.child_by_field_name("left")
            if pattern is not None and pattern.type == "parenthesized_expression":
                pattern = pattern.named_children[0] if pattern.named_children else None
        if pattern is not None and pattern.type in ("object_pattern", "object"):
            for path, field_node in _pattern_fields(self.parsed, pattern):
                sym = f"{{ {path or '...'} }} = {text(top)}"
                read = self.add(field_node, source, path, sym, route)
                self.bind(_bound_name(self.parsed, field_node), read)
            return
        if pattern is not None and pattern.type == "identifier":
            return  # an alias; its uses are reported where they happen

        # Anything else uses the whole object: spread, ORM data, logger argument.
        self.add(node, source, None, text(top), route)


def find_request_fields(
    parsed: ParsedFile,
    rel_path: str | None = None,
    sources: Iterable[str] = DEFAULT_SOURCES,
) -> list[RequestField]:
    """Every request-field read in one parsed file, in source order."""
    return request_field_facts(parsed, rel_path, sources).fields


def request_field_facts(
    parsed: ParsedFile,
    rel_path: str | None = None,
    sources: Iterable[str] = DEFAULT_SOURCES,
) -> FieldFacts:
    """Request-field reads with their positions and local bindings, for the flow linker."""
    unknown = set(sources) - KNOWN_SOURCES
    if unknown:
        raise ValueError(f"unknown request sources: {sorted(unknown)}")
    path = rel_path or parsed.path.as_posix()
    return _Extractor(parsed, path, frozenset(sources)).run()


@dataclass
class CodeScanReport:
    root: str
    fields: list[RequestField]
    files_scanned: int
    errors: dict[str, str]  # file -> error
    sinks: list = field(default_factory=list)  # list[Sink]
    flows: list = field(default_factory=list)  # list[Flow]


def scan_paths(root: str | Path, sources: Iterable[str] = DEFAULT_SOURCES) -> CodeScanReport:
    """Parse every JS/TS file under `root` and collect reads, sinks and the flows between them.

    A file that cannot be read is recorded in `errors`; the scan moves on.
    tree-sitter recovers from syntax errors, so a broken file still yields
    whatever it can.
    """
    from datatrail.scanner.code.flows import analyse_file  # builds on this module

    root = Path(root)
    base = root if root.is_dir() else root.parent
    report = CodeScanReport(root.as_posix(), [], 0, {})
    for path in iter_source_files(root):
        rel = path.relative_to(base).as_posix()
        try:
            parsed = parse_file(path)
        except OSError as exc:
            report.errors[rel] = f"{type(exc).__name__}: {exc}"[:300]
            continue
        report.files_scanned += 1
        facts = analyse_file(parsed, rel, sources)
        report.fields.extend(facts.fields)
        report.sinks.extend(facts.sinks)
        report.flows.extend(facts.flows)
    return report
