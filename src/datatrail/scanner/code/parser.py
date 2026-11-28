"""Parse JavaScript and TypeScript files with tree-sitter.

The code extra provides the grammars: `pip install -e ".[code]"`. Languages
are loaded lazily, so importing this module does not need the extra; parsing
does.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import Path

# File extension -> grammar name.
EXTENSIONS: dict[str, str] = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
}

# Directories that never hold application source worth scanning.
SKIP_DIRS = frozenset(
    {"node_modules", ".git", "dist", "build", "coverage", ".next", ".turbo", "out", ".venv"}
)


class MissingGrammarError(RuntimeError):
    """The tree-sitter packages from the `code` extra are not installed."""


@dataclass(frozen=True)
class ParsedFile:
    path: Path
    language: str
    source: bytes
    tree: object  # tree_sitter.Tree; typed loosely so the extra stays optional

    @property
    def root(self):
        return self.tree.root_node

    def text(self, node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def language_for(path: str | Path) -> str | None:
    """Grammar name for a file, or None if DataTrail does not parse it."""
    name = str(path)
    if name.endswith(".d.ts"):  # type declarations carry no runtime flows
        return None
    return EXTENSIONS.get(Path(name).suffix.lower())


@cache
def _parser(language: str):
    try:
        from tree_sitter import Language, Parser
    except ImportError as exc:
        hint = 'scan-code needs the code extra: pip install -e ".[code]"'
        raise MissingGrammarError(hint) from exc

    if language == "javascript":
        import tree_sitter_javascript as grammar

        lang = grammar.language()
    elif language in ("typescript", "tsx"):
        import tree_sitter_typescript as grammar

        lang = grammar.language_tsx() if language == "tsx" else grammar.language_typescript()
    else:
        raise ValueError(f"unsupported language: {language}")
    return Parser(Language(lang))


def parse_source(source: bytes | str, language: str, path: str | Path = "<memory>") -> ParsedFile:
    if isinstance(source, str):
        source = source.encode("utf-8")
    tree = _parser(language).parse(source)
    return ParsedFile(Path(path), language, source, tree)


def parse_file(path: str | Path) -> ParsedFile:
    path = Path(path)
    language = language_for(path)
    if language is None:
        raise ValueError(f"not a JavaScript/TypeScript file: {path}")
    return parse_source(path.read_bytes(), language, path)


def iter_source_files(root: str | Path) -> Iterator[Path]:
    """Every parseable file under `root` (or `root` itself), skipping vendored dirs."""
    root = Path(root)
    if root.is_file():
        if language_for(root):
            yield root
        return
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        if path.is_file() and language_for(path):
            yield path
