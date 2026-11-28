"""Code scanner: tree-sitter frontends, taint engine, Prisma resolver.

Owner: Thomas (Code analysis)
Scope: request-field sources, ORM / logger / outbound-HTTP sinks, schema.prisma
field -> table/column mapping. Emits code_field and code_sink findings.

Implemented so far (Week 0 spike): request-field sources in Express handlers.
"""

from datatrail.scanner.code.findings import element_hints, to_findings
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
    "RequestField",
    "element_hints",
    "find_request_fields",
    "scan_paths",
    "to_findings",
]
