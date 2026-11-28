import pytest

pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from datatrail.scanner.code.parser import (  # noqa: E402
    iter_source_files,
    language_for,
    parse_file,
    parse_source,
)


@pytest.mark.parametrize(
    ("name", "language"),
    [
        ("app.js", "javascript"),
        ("server.mjs", "javascript"),
        ("config.cjs", "javascript"),
        ("View.jsx", "javascript"),
        ("routes/users.ts", "typescript"),
        ("Page.tsx", "tsx"),
        ("types/express.d.ts", None),
        ("README.md", None),
        ("schema.prisma", None),
    ],
)
def test_language_for(name, language):
    assert language_for(name) == language


def test_parses_typescript_with_type_annotations():
    parsed = parse_source("const f = (req: Request): void => { req.body.email };", "typescript")
    assert not parsed.root.has_error
    assert parsed.text(parsed.root).startswith("const f")


def test_parses_tsx():
    parsed = parse_source("export const A = () => <div>{props.name}</div>;", "tsx")
    assert not parsed.root.has_error


def test_parse_file_rejects_unknown_extension(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError):
        parse_file(path)


def test_iter_source_files_skips_node_modules_and_declarations(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.ts").write_text("", encoding="utf-8")
    (tmp_path / "src" / "types.d.ts").write_text("", encoding="utf-8")
    (tmp_path / "node_modules" / "express").mkdir(parents=True)
    (tmp_path / "node_modules" / "express" / "index.js").write_text("", encoding="utf-8")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "app.js").write_text("", encoding="utf-8")

    found = [p.relative_to(tmp_path).as_posix() for p in iter_source_files(tmp_path)]
    assert found == ["src/app.ts"]


def test_iter_source_files_accepts_a_single_file(tmp_path):
    path = tmp_path / "server.js"
    path.write_text("", encoding="utf-8")
    assert list(iter_source_files(path)) == [path]
