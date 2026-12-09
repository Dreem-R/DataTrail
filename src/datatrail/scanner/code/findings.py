"""Turn request-field reads and flows into metadata-only Findings.

`code_field`: a request field whose name points at an element.
`code_sink`: a sink that such a field reaches (see `flows.py`), with the sink
type and, for outbound HTTP, the destination host.

The only evidence is still the field name, so an element comes from the shared
column-name dictionary (`datatrail.detectors.names`) and gets the same
name-only confidence the detectors use.
"""

from collections.abc import Iterable
from uuid import UUID

from datatrail import __version__
from datatrail.common.elements import Element
from datatrail.common.finding import (
    CodeFieldLocation,
    CodeSinkLocation,
    Evidence,
    Finding,
    ScannerKind,
)
from datatrail.detectors import NAME_ONLY_CONFIDENCE, name_hints
from datatrail.scanner.code.flows import Flow
from datatrail.scanner.code.sources import RequestField


def element_hints(field: RequestField) -> list[Element]:
    """Elements the field's name points at, e.g. `req.body.mobileNumber` -> MOBILE."""
    return name_hints(field.leaf) if field.leaf else []


def to_findings(
    fields: Iterable[RequestField],
    scan_id: UUID,
    confidence: float = NAME_ONLY_CONFIDENCE,
) -> list[Finding]:
    findings = []
    for f in fields:
        for element in element_hints(f):
            findings.append(
                Finding(
                    scan_id=scan_id,
                    scanner=ScannerKind.CODE,
                    scanner_version=__version__,
                    element=element,
                    confidence=confidence,
                    location=CodeFieldLocation(file=f.file, line=f.line, symbol=f.symbol),
                    evidence=Evidence(name_hint=True),
                )
            )
    return findings


def sink_findings(
    flows: Iterable[Flow],
    scan_id: UUID,
    confidence: float = NAME_ONLY_CONFIDENCE,
) -> list[Finding]:
    """One `code_sink` Finding per sink and element reaching it, e.g. EMAIL -> logger.info."""
    seen = set()
    findings = []
    for flow in flows:
        sink = flow.sink
        for element in element_hints(flow.field):
            if (sink, element) in seen:
                continue
            seen.add((sink, element))
            findings.append(
                Finding(
                    scan_id=scan_id,
                    scanner=ScannerKind.CODE,
                    scanner_version=__version__,
                    element=element,
                    confidence=confidence,
                    location=CodeSinkLocation(
                        file=sink.file,
                        line=sink.line,
                        symbol=sink.symbol,
                        sink_type=sink.sink_type,
                        host=sink.host,
                    ),
                    evidence=Evidence(name_hint=True),
                )
            )
    return findings
