"""The Finding contract: what every scanner sends to the platform.

Findings carry metadata only: element type, location, counts and salted
hashes. They must never carry raw personal data, which is why every model
forbids extra fields.

If you change these models:
  1. bump SCHEMA_VERSION (rules in schemas/README.md),
  2. run `python scripts/export_schema.py`,
  3. get review from all four owners.
CI fails if the models change without a bump (tests/test_contract.py).
"""

from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from datatrail.common.elements import Element

SCHEMA_VERSION = "0.1.0"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ScannerKind(StrEnum):
    DB = "db"
    CODE = "code"
    LOG = "log"


class SinkType(StrEnum):
    ORM_WRITE = "orm_write"
    LOGGER = "logger"
    HTTP_OUT = "http_out"
    RESPONSE = "response"


class ColumnLocation(_Strict):
    kind: Literal["column"] = "column"
    db: str
    schema_name: str = "public"
    table: str
    column: str


class CodeFieldLocation(_Strict):
    """A personal-data value entering code, e.g. `req.body.email`."""

    kind: Literal["code_field"] = "code_field"
    file: str
    line: int = Field(ge=1)
    symbol: str


class CodeSinkLocation(_Strict):
    """A place where personal data leaves a function: ORM write, logger, HTTP call."""

    kind: Literal["code_sink"] = "code_sink"
    file: str
    line: int = Field(ge=1)
    symbol: str
    sink_type: SinkType
    host: str | None = None


class LogLocation(_Strict):
    kind: Literal["log_file"] = "log_file"
    path: str
    line: int | None = Field(default=None, ge=1)


Location = Annotated[
    ColumnLocation | CodeFieldLocation | CodeSinkLocation | LogLocation,
    Field(discriminator="kind"),
]


class Evidence(_Strict):
    sampled_rows: int | None = Field(default=None, ge=0)
    matches: int | None = Field(default=None, ge=0)
    validator: str | None = None
    name_hint: bool = False


class ValueSignature(_Strict):
    """MinHash over salted value hashes, used to link columns holding the same values."""

    minhash: list[int]
    salt_id: str


class Finding(_Strict):
    schema_version: str = SCHEMA_VERSION
    scan_id: UUID
    scanner: ScannerKind
    scanner_version: str
    element: Element
    confidence: float = Field(ge=0.0, le=1.0)
    location: Location
    evidence: Evidence = Evidence()
    value_signature: ValueSignature | None = None
