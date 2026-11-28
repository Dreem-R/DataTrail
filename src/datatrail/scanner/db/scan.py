"""Scan every table of a data source and produce metadata-only Findings."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from uuid import UUID, uuid4

from datatrail import __version__
from datatrail.common.finding import ColumnLocation, Evidence, Finding, ScannerKind
from datatrail.scanner.db.sampling import DEFAULT_SAMPLE_SIZE
from datatrail.scanner.db.scoring import DEFAULT_MIN_CONFIDENCE, score_column
from datatrail.scanner.db.source import DataSource, Table


@dataclass
class ScanReport:
    scan_id: UUID
    database: str
    findings: list[Finding] = field(default_factory=list)
    tables_scanned: int = 0
    columns_scanned: int = 0
    sample_methods: Counter[str] = field(default_factory=Counter)
    errors: dict[str, str] = field(default_factory=dict)  # table -> error type and message


def scan(
    source: DataSource,
    *,
    schemas: list[str] | None = None,
    sample_size: int = DEFAULT_SAMPLE_SIZE,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    scan_id: UUID | None = None,
    on_table: Callable[[Table], None] | None = None,
) -> ScanReport:
    """Sample each table once, score each column, and return the findings.

    One failing table (missing permission, timeout) is recorded in
    `report.errors`, and the scan moves on.
    """
    report = ScanReport(scan_id=scan_id or uuid4(), database=source.database)

    for table in source.tables(schemas):
        if on_table:
            on_table(table)
        try:
            sample = source.sample(table, sample_size)
        except Exception as exc:  # one bad table must not stop the scan
            report.errors[table.qualified_name] = f"{type(exc).__name__}: {exc}".strip()[:300]
            continue

        report.tables_scanned += 1
        report.sample_methods[sample.method] += 1
        for column in table.columns:
            report.columns_scanned += 1
            for s in score_column(column.name, sample.values.get(column.name, []), min_confidence):
                report.findings.append(
                    Finding(
                        scan_id=report.scan_id,
                        scanner=ScannerKind.DB,
                        scanner_version=__version__,
                        element=s.element,
                        confidence=s.confidence,
                        location=ColumnLocation(
                            db=source.database,
                            schema_name=table.schema,
                            table=table.name,
                            column=column.name,
                        ),
                        evidence=Evidence(
                            sampled_rows=s.examined,
                            matches=s.matches,
                            validator=s.detector,
                            name_hint=s.name_hint,
                        ),
                    )
                )
    return report
