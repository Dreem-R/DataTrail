"""Database scanner: read-only PostgreSQL (then MySQL) connectors and sampling.

Owner: Ruchak (Detection & data stores)

Flow: list tables -> sample each table once -> score each column with the
detectors and the column name -> emit metadata-only `Finding`s. Sampled values
stay in memory and are never written or logged.

    from datatrail.scanner.db import PostgresSource, scan
    with PostgresSource(dsn) as source:
        report = scan(source)

MinHash value signatures for column linking come in weeks 9-12.
"""

from datatrail.scanner.db.postgres import PostgresSource
from datatrail.scanner.db.sampling import DEFAULT_SAMPLE_SIZE, miss_probability, plan_sample
from datatrail.scanner.db.scan import ScanReport, scan
from datatrail.scanner.db.scoring import DEFAULT_MIN_CONFIDENCE, score_column

__all__ = [
    "DEFAULT_MIN_CONFIDENCE",
    "DEFAULT_SAMPLE_SIZE",
    "PostgresSource",
    "ScanReport",
    "miss_probability",
    "plan_sample",
    "scan",
    "score_column",
]
