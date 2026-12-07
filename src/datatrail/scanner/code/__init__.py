"""Code scanner: tree-sitter frontends, taint engine, Prisma resolver.

Owner: Thomas (Code analysis)
Scope: request-field sources, ORM / logger / outbound-HTTP sinks, schema.prisma
field -> table/column mapping. Emits code_field and code_sink findings.

Implemented: request-field sources (SCRUM-17), sinks and the direct flows from
fields to sinks inside a handler (SCRUM-18), and the schema.prisma
field -> table/column map (SCRUM-20).
"""

from datatrail.scanner.code.findings import element_hints, sink_findings, to_findings
from datatrail.scanner.code.flows import FileFacts, Flow, analyse_file
from datatrail.scanner.code.prisma import PrismaField, PrismaSchema, load_schema, parse_schema
from datatrail.scanner.code.sinks import Sink, find_sinks, host_of
from datatrail.scanner.code.sources import (
    DEFAULT_SOURCES,
    KNOWN_SOURCES,
    CodeScanReport,
    RequestField,
    find_request_fields,
    scan_paths,
)

__all__ = [
    "DEFAULT_SOURCES",
    "KNOWN_SOURCES",
    "CodeScanReport",
    "FileFacts",
    "Flow",
    "PrismaField",
    "PrismaSchema",
    "RequestField",
    "Sink",
    "analyse_file",
    "element_hints",
    "find_request_fields",
    "find_sinks",
    "host_of",
    "load_schema",
    "parse_schema",
    "scan_paths",
    "sink_findings",
    "to_findings",
]
