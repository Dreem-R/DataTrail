"""What the scanner needs from a database, independent of the engine.

PostgreSQL implements this today, MySQL later. Tests use an in-memory fake, so
the scanning and scoring logic is tested without a database.
"""

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class Column:
    name: str
    data_type: str


@dataclass(frozen=True)
class Table:
    schema: str
    name: str
    columns: tuple[Column, ...]
    estimated_rows: int | None = None  # None when the engine has no statistics yet

    @property
    def qualified_name(self) -> str:
        return f"{self.schema}.{self.name}"


@dataclass
class Sample:
    """Sampled values for one table, as text, column by column.

    Lives only in memory for the duration of scoring. Never written anywhere.
    """

    method: str
    values: dict[str, list[str | None]] = field(default_factory=dict)

    @property
    def row_count(self) -> int:
        return max((len(v) for v in self.values.values()), default=0)


class DataSource(Protocol):
    database: str

    def tables(self, schemas: list[str] | None = None) -> list[Table]:
        """Tables and their scannable columns."""
        ...

    def sample(self, table: Table, n: int) -> Sample:
        """Up to `n` rows from `table`, with every scannable column cast to text."""
        ...
