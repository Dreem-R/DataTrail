"""Parse schema.prisma: map every model field to its table and column (SCRUM-20, FR-10).

    model User {                        User.id        -> users.id
      id        Int     @id             User.email     -> users.email
      email     String  @unique         User.createdAt -> users.created_at
      createdAt DateTime @map("created_at")
      posts     Post[]                  (relation field: no column)
      @@map("users")
    }

`@map` renames a column and `@@map` renames a table; without them the column
is the field name and the table is the model name. `@@schema("auth")` is kept
for multi-schema databases. A schema split over several files (a
`prisma/schema/` folder, Prisma 5.15+) is read as one: relations may point at
a model in another file.

This is a small line-based parser for the subset of the Prisma schema language
that decides names. It needs no tree-sitter grammar and never connects to a
database.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

from datatrail.scanner.code.parser import SKIP_DIRS

_BLOCK = re.compile(r"^(model|view|enum|type|datasource|generator)\s+(\w+)\s*\{\s*$")
_FIELD = re.compile(
    r"^(?P<name>\w+)\s+(?P<type>\w+(?:\.\w+)?)(?P<args>\([^)]*\))?(?P<list>\[\])?(?P<opt>\?)?"
    r"(?P<rest>.*)$"
)
_MAP = re.compile(r'(?<!@)@map\(\s*(?:name\s*:\s*)?"([^"]*)"')
_MODEL_MAP = re.compile(r'@@map\(\s*(?:name\s*:\s*)?"([^"]*)"')
_MODEL_SCHEMA = re.compile(r'@@schema\(\s*"([^"]*)"')


@dataclass(frozen=True, order=True)
class PrismaField:
    """One scalar field of a model and the physical column behind it."""

    model: str
    field: str
    table: str
    column: str
    type: str  # String, Int, DateTime, an enum name, Unsupported, ...
    optional: bool
    is_list: bool
    file: str
    line: int  # 1-based
    schema: str | None = None  # from @@schema, for multi-schema databases


@dataclass
class PrismaSchema:
    files: list[str] = field(default_factory=list)
    fields: list[PrismaField] = field(default_factory=list)
    tables: dict[str, str] = field(default_factory=dict)  # model -> table
    errors: dict[str, str] = field(default_factory=dict)  # file -> error

    def model_for(self, accessor: str) -> str | None:
        """The model behind a client accessor: `prisma.userProfile` -> "UserProfile"."""
        for model in self.tables:
            if model[:1].lower() + model[1:] == accessor or model == accessor:
                return model
        return None

    def table_for(self, accessor: str) -> str | None:
        model = self.model_for(accessor)
        return self.tables.get(model) if model else None

    def column_for(self, model: str, name: str) -> str | None:
        for f in self.fields:
            if f.model == model and f.field == name:
                return f.column
        return None


def _strip_comment(line: str) -> str:
    """Drop a `//` or `///` comment, but not `//` inside a string such as a URL."""
    in_string = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and in_string:
            i += 2
            continue
        if ch == '"':
            in_string = not in_string
        elif ch == "/" and not in_string and line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def _blocks(text: str):
    """(kind, name, start line, [(line number, line)]) for each top-level block."""
    current = None
    for number, raw in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw).strip()
        if current is None:
            match = _BLOCK.match(line)
            if match:
                current = (match.group(1), match.group(2), number, [])
        elif line == "}":
            yield current
            current = None
        elif line:
            current[3].append((number, line))


def find_schema_files(root: str | Path) -> list[Path]:
    """Every `.prisma` file under `root`, skipping node_modules, build output and VCS."""
    root = Path(root)
    if root.is_file():
        return [root] if root.suffix == ".prisma" else []
    found = []
    for path in sorted(root.rglob("*.prisma")):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        found.append(path)
    return found


def parse_schema(sources: dict[str, str]) -> PrismaSchema:
    """Parse one schema given as {file name: text}; several files are one schema."""
    blocks = [(name, block) for name, text in sources.items() for block in _blocks(text)]
    models = {b[1] for _, b in blocks if b[0] in ("model", "view")}

    schema = PrismaSchema(files=sorted(sources))
    for file, (kind, model, _start, lines) in blocks:
        if kind not in ("model", "view"):
            continue
        table, db_schema = model, None
        for _, line in lines:
            if line.startswith("@@"):
                if m := _MODEL_MAP.search(line):
                    table = m.group(1)
                if m := _MODEL_SCHEMA.search(line):
                    db_schema = m.group(1)
        schema.tables[model] = table

        for number, line in lines:
            if line.startswith("@"):
                continue
            m = _FIELD.match(line)
            if m is None:
                continue
            if m.group("type") in models:  # relation field: lives on the other side's FK
                continue
            mapped = _MAP.search(m.group("rest"))
            schema.fields.append(
                PrismaField(
                    model=model,
                    field=m.group("name"),
                    table=table,
                    column=mapped.group(1) if mapped else m.group("name"),
                    type=m.group("type"),
                    optional=bool(m.group("opt")),
                    is_list=bool(m.group("list")),
                    file=file,
                    line=number,
                    schema=db_schema,
                )
            )
    schema.fields.sort(key=lambda f: (f.file, f.line))
    return schema


def load_schema(root: str | Path) -> PrismaSchema:
    """Find and parse every `.prisma` file under `root` (a repo, a folder or one file)."""
    root = Path(root)
    base = root if root.is_dir() else root.parent
    sources: dict[str, str] = {}
    errors: dict[str, str] = {}
    for path in find_schema_files(root):
        rel = path.relative_to(base).as_posix()
        try:
            sources[rel] = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors[rel] = f"{type(exc).__name__}: {exc}"[:300]
    schema = parse_schema(sources)
    schema.errors = errors
    return schema
