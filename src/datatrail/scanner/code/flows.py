"""Link request fields to the sinks they reach inside the same handler (FR-07).

A field reaches a sink when either

    the read sits in the call's arguments     logger.info(`user ${req.body.email}`)
    a local variable bound to the read is      const { email } = req.body
    used in the call's arguments               prisma.user.create({ data: { email } })

This is the direct, one-step case only. Reassignments, values passed through
other functions (function summaries, ROADMAP W9-12) and shadowing by an inner
variable of the same name are not followed.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from datatrail.scanner.code.parser import ParsedFile
from datatrail.scanner.code.sinks import Sink, find_sink_calls
from datatrail.scanner.code.sources import (
    DEFAULT_SOURCES,
    RequestField,
    request_field_facts,
)

_NAME_NODES = frozenset({"identifier", "shorthand_property_identifier"})


@dataclass(frozen=True, order=True)
class Flow:
    """A request field that reaches a sink."""

    field: RequestField
    sink: Sink
    via: str | None = None  # local variable it passed through; None when read in the call


@dataclass(frozen=True)
class FileFacts:
    fields: list[RequestField]
    sinks: list[Sink]
    flows: list[Flow]


def _names_used(parsed: ParsedFile, node) -> set[str]:
    """Identifiers referenced anywhere below `node`, including `{ email }` shorthands."""
    names = set()
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in _NAME_NODES:
            names.add(parsed.text(n))
        stack.extend(n.named_children)
    return names


def analyse_file(
    parsed: ParsedFile,
    rel_path: str | None = None,
    sources: Iterable[str] = DEFAULT_SOURCES,
) -> FileFacts:
    """Request-field reads, sinks and the direct flows between them in one file."""
    facts = request_field_facts(parsed, rel_path, sources)
    sink_calls = find_sink_calls(parsed, rel_path)

    flows: dict[tuple[RequestField, Sink], Flow] = {}
    for sink, call in sink_calls:
        args = call.child_by_field_name("arguments")
        if args is None:
            continue
        for start, read in facts.reads:
            if args.start_byte <= start < args.end_byte:
                flows[(read, sink)] = Flow(read, sink)
        if not facts.bindings:
            continue
        used = _names_used(parsed, args)
        for scope_start, scope_end, name, read in facts.bindings:
            if (
                name in used
                and scope_start <= call.start_byte
                and call.end_byte <= scope_end
                and (read, sink) not in flows
            ):
                flows[(read, sink)] = Flow(read, sink, via=name)

    return FileFacts(facts.fields, [s for s, _ in sink_calls], sorted(flows.values()))
