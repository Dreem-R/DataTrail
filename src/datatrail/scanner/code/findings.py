"""Turn request-field reads into metadata-only `code_field` Findings.

At this stage the only evidence is the field name, so an element is assigned
from the shared column-name dictionary (`datatrail.detectors.names`) and gets
the same name-only confidence the detectors use. Taint flow to sinks (W6-7)
will raise or lower it.
"""

from collections.abc import Iterable
from uuid import UUID

from datatrail import __version__
from datatrail.common.elements import Element
from datatrail.common.finding import CodeFieldLocation, Evidence, Finding, ScannerKind
from datatrail.detectors import NAME_ONLY_CONFIDENCE, name_hints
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
