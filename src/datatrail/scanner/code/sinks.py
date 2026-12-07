"""Find sinks: calls where data leaves an Express app (SCRUM-18, part of FR-07).

    orm_write   prisma.<model>.create / createMany / update / updateMany / upsert,
                on a PrismaClient (`prisma`, `this.prisma`, `db`, a transaction `tx`,
                or any name assigned from `new PrismaClient()` in the file)
    logger      console.log / info / warn / error / debug / trace, and
                <logger>.info / warn / error / ... on winston and pino loggers
                (`logger`, `log`, `req.log`, `this.logger`, or a name assigned from
                `winston.createLogger()` / `pino()` in the file)
    http_out    fetch(url), axios(config), axios.get / post / ...(url), and the same
                methods on an instance from `axios.create()`

For `http_out` the destination host is recorded when the URL is a literal, a
template string whose host comes before any `${...}`, or a relative URL on an
axios instance whose `baseURL` is a literal. Matching is by name, file by file:
a logger or client imported under an unusual name is missed.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from datatrail.common.finding import SinkType
from datatrail.scanner.code.parser import ParsedFile

PRISMA_WRITE_METHODS = frozenset(
    {"create", "createMany", "createManyAndReturn", "update", "updateMany", "upsert"}
)
PRISMA_CLIENT_NAMES = frozenset({"prisma", "db", "tx"})

CONSOLE_METHODS = frozenset({"log", "info", "warn", "error", "debug", "trace"})
LOGGER_METHODS = CONSOLE_METHODS | frozenset({"fatal", "verbose", "http", "silly"})
LOGGER_NAMES = frozenset({"logger", "log", "winston", "pino"})
LOGGER_FACTORIES = frozenset({"winston.createLogger", "createLogger", "pino", "pino.default"})

HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request"})
FETCH_NAMES = frozenset({"fetch", "globalThis.fetch", "window.fetch"})


@dataclass(frozen=True, order=True)
class Sink:
    """One call that writes data to the database, a log or another service."""

    file: str
    line: int  # 1-based
    column: int  # 1-based
    sink_type: SinkType
    symbol: str  # the callee as written, e.g. "prisma.user.create"
    model: str | None = None  # Prisma model accessor for orm_write, e.g. "user"
    host: str | None = None  # destination host for http_out, when it is a literal


def _compact(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _string_value(parsed: ParsedFile, node) -> str | None:
    """A string literal's value, or a template string's text up to its first `${`.

    A template that stops early ends in "${", so `host_of` can tell that the
    rest of the URL is not known.
    """
    if node is None:
        return None
    if node.type == "string":
        return parsed.text(node)[1:-1]
    if node.type == "template_string":
        text = parsed.text(node)[1:-1]
        head, sep, _ = text.partition("${")
        return head + sep
    return None


_SCHEME = re.compile(r"^(https?:)?//", re.IGNORECASE)


def host_of(url: str | None) -> str | None:
    """`https://api.example.in/v1/x` -> "api.example.in".

    None for a relative URL, or when part of the host is computed
    (`https://${region}.example.in`).
    """
    if not url or not _SCHEME.match(url):
        return None
    authority = _SCHEME.sub("", url)
    for end in "/?#":
        authority = authority.split(end, 1)[0]
    if not authority or "${" in authority:
        return None
    return urlsplit("//" + authority).hostname


def _last_name(parsed: ParsedFile, node) -> str | None:
    """`prisma` -> prisma, `this.prisma` -> prisma, `req.log` -> log."""
    if node is None:
        return None
    if node.type in ("identifier", "this"):
        return parsed.text(node)
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return parsed.text(prop) if prop is not None else None
    return None


def _member_parts(node) -> tuple | None:
    """(object, property) of a member expression, or None."""
    if node is None or node.type != "member_expression":
        return None
    return node.child_by_field_name("object"), node.child_by_field_name("property")


def _object_property(parsed: ParsedFile, obj, key: str):
    """Value node of `key: ...` in an object literal, or None."""
    if obj is None or obj.type != "object":
        return None
    for pair in obj.named_children:
        if pair.type != "pair":
            continue
        k = pair.child_by_field_name("key")
        if k is not None and (_string_value(parsed, k) or parsed.text(k)) == key:
            return pair.child_by_field_name("value")
    return None


class _SinkFinder:
    def __init__(self, parsed: ParsedFile, rel_path: str):
        self.parsed = parsed
        self.file = rel_path
        self.prisma_names = set(PRISMA_CLIENT_NAMES)
        self.logger_names = set(LOGGER_NAMES)
        self.axios_instances: dict[str, str | None] = {}  # name -> baseURL host
        self._collect_declarations()

    def _calls(self) -> Iterator:
        stack = [self.parsed.root]
        while stack:
            n = stack.pop()
            if n.type == "call_expression":
                yield n
            stack.extend(reversed(n.named_children))

    def _collect_declarations(self) -> None:
        """Names bound to a PrismaClient, a logger or an axios instance in this file."""
        stack = [self.parsed.root]
        text = self.parsed.text
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type not in (
                "variable_declarator",
                "assignment_expression",
                "public_field_definition",
            ):
                continue
            if n.type == "assignment_expression":
                name, value = n.child_by_field_name("left"), n.child_by_field_name("right")
            else:
                name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
            target = _last_name(self.parsed, name)
            if not target or value is None:
                continue
            if value.type == "await_expression" and value.named_children:
                value = value.named_children[0]
            if value.type == "new_expression":
                ctor = value.child_by_field_name("constructor")
                if ctor is not None and text(ctor).endswith("PrismaClient"):
                    self.prisma_names.add(target)
            elif value.type == "call_expression":
                callee = _compact(text(value.child_by_field_name("function")))
                if callee in LOGGER_FACTORIES:
                    self.logger_names.add(target)
                elif callee == "axios.create":
                    args = value.child_by_field_name("arguments")
                    config = args.named_children[0] if args and args.named_children else None
                    base = _object_property(self.parsed, config, "baseURL")
                    self.axios_instances[target] = host_of(_string_value(self.parsed, base))

    def run(self) -> list[tuple[Sink, object]]:
        found = []
        for call in self._calls():
            sink = self._classify(call)
            if sink is not None:
                found.append((sink, call))
        return sorted(found, key=lambda pair: pair[0])

    def _sink(self, call, kind: SinkType, model=None, host=None) -> Sink:
        line, col = call.start_point
        callee = call.child_by_field_name("function")
        symbol = _compact(self.parsed.text(callee))
        return Sink(self.file, line + 1, col + 1, kind, symbol, model, host)

    def _first_arg(self, call):
        args = call.child_by_field_name("arguments")
        return args.named_children[0] if args is not None and args.named_children else None

    def _classify(self, call) -> Sink | None:
        text = self.parsed.text
        callee = call.child_by_field_name("function")
        if callee is None:
            return None
        name = _compact(text(callee))

        # fetch(url) and axios(url | config)
        if callee.type == "identifier" or name in FETCH_NAMES:
            if name in FETCH_NAMES:
                return self._sink(call, SinkType.HTTP_OUT, host=self._url_host(call))
            if name == "axios" or name in self.axios_instances:
                return self._sink(call, SinkType.HTTP_OUT, host=self._url_host(call, name))
            return None

        parts = _member_parts(callee)
        if parts is None:
            return None
        recv, prop = parts
        method = text(prop) if prop is not None else None

        # prisma.user.create(...)
        inner = _member_parts(recv)
        if method in PRISMA_WRITE_METHODS and inner is not None:
            client, model = inner
            model_name = text(model) if model is not None else ""
            if _last_name(self.parsed, client) in self.prisma_names and not model_name.startswith(
                "$"
            ):
                return self._sink(call, SinkType.ORM_WRITE, model=model_name)

        recv_name = _last_name(self.parsed, recv)
        # console.log(...), logger.info(...)
        if recv_name == "console" and method in CONSOLE_METHODS:
            return self._sink(call, SinkType.LOGGER)
        if method in LOGGER_METHODS and recv_name is not None:
            lowered = recv_name.lower()
            if (
                recv_name in self.logger_names
                or lowered in LOGGER_NAMES
                or lowered.endswith("logger")
            ):
                return self._sink(call, SinkType.LOGGER)

        # axios.post(url, ...), api.get(url) on an axios.create() instance
        if method in HTTP_METHODS and recv is not None and recv.type == "identifier":
            client = text(recv)
            if client == "axios" or client in self.axios_instances:
                return self._sink(call, SinkType.HTTP_OUT, host=self._url_host(call, client))
        return None

    def _url_host(self, call, client: str | None = None) -> str | None:
        first = self._first_arg(call)
        url = _string_value(self.parsed, first)
        if url is None and first is not None and first.type == "object":  # axios({ url })
            url = _string_value(self.parsed, _object_property(self.parsed, first, "url"))
        host = host_of(url)
        if host is None and client in self.axios_instances:
            host = self.axios_instances[client]  # relative URL on an instance with a baseURL
        return host


def find_sink_calls(parsed: ParsedFile, rel_path: str | None = None) -> list[tuple[Sink, object]]:
    """Every sink in one parsed file with its call node, in source order."""
    return _SinkFinder(parsed, rel_path or parsed.path.as_posix()).run()


def find_sinks(parsed: ParsedFile, rel_path: str | None = None) -> list[Sink]:
    """Every ORM write, logger call and outbound HTTP call in one parsed file."""
    return [sink for sink, _ in find_sink_calls(parsed, rel_path)]
