import json
from pathlib import Path
from uuid import uuid4

import pytest

pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from datatrail import cli  # noqa: E402
from datatrail.cli import main  # noqa: E402
from datatrail.common.elements import Element  # noqa: E402
from datatrail.common.finding import Finding  # noqa: E402
from datatrail.scanner.code import (  # noqa: E402
    DEFAULT_SOURCES,
    KNOWN_SOURCES,
    scan_paths,
    to_findings,
)

FIXTURE = Path(__file__).parent / "fixtures" / "express_app"


def test_cli_source_choices_match_the_scanner():
    assert set(cli.KNOWN_SOURCES) == KNOWN_SOURCES
    assert set(cli.DEFAULT_SOURCES) == DEFAULT_SOURCES


def test_findings_use_field_names_and_carry_no_values():
    report = scan_paths(FIXTURE)
    findings = to_findings(report.fields, uuid4())
    by_symbol = {(f.location.symbol, f.element) for f in findings}

    assert ("{ email } = req.body", Element.EMAIL) in by_symbol
    assert ("{ phone } = req.body", Element.MOBILE) in by_symbol
    assert ("req.query.pan", Element.PAN) in by_symbol
    assert ("req.body.payer.upi_id", Element.UPI) in by_symbol
    assert ("{ body: { aadhaar } } = req", Element.AADHAAR) in by_symbol
    # Fields with no personal-data name (city, items, whole body) give no finding.
    assert not any("city" in s or "items" in s for s, _ in by_symbol)
    for f in findings:
        assert f.scanner == "code"
        assert f.location.kind == "code_field"
        assert f.evidence.name_hint is True
        Finding.model_validate_json(f.model_dump_json())  # still valid under the contract


def test_scan_code_text_output(capsys):
    assert main(["scan-code", str(FIXTURE)]) == 0
    out, err = capsys.readouterr()
    assert "src/routes/users.ts" in out
    assert "POST /users" in out
    assert "req.query.pan" in out and "PAN" in out
    assert 'req.query?.["city"]' in out  # printed even though it is not personal data
    assert "2 files, 14 request-field reads, 10 look like personal data" in err
    assert "5 sinks, 8 field-to-sink flows (6 carry personal data)" in err


def test_scan_code_text_output_shows_sinks_and_what_reaches_them(capsys):
    assert main(["scan-code", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "-> orm_write prisma.user.create model user" in out
    assert "<- req.body: phone as mobile  MOBILE" in out
    assert "-> http_out  axios.post host psp.example.in" in out
    assert "<- req.body: (whole object)" in out
    assert "-> logger    console.log\n" in out  # a sink no request data reaches


def test_scan_code_pii_only_hides_other_fields(capsys):
    assert main(["scan-code", str(FIXTURE), "--pii-only"]) == 0
    out = capsys.readouterr().out
    assert "city" not in out
    assert "email" in out
    assert "axios.post" not in out  # only the whole body reaches it
    assert "prisma.user.create" in out


def test_scan_code_json_and_out(tmp_path, capsys):
    assert main(["scan-code", str(FIXTURE), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    kinds = [r["location"]["kind"] for r in rows]
    assert kinds.count("code_field") == 10
    assert kinds.count("code_sink") == 6
    sink_rows = {
        (r["element"], r["location"]["symbol"], r["location"]["sink_type"])
        for r in rows
        if r["location"]["kind"] == "code_sink"
    }
    assert ("MOBILE", "prisma.user.create", "orm_write") in sink_rows
    assert ("EMAIL", "logger.info", "logger") in sink_rows
    for r in rows:
        Finding.model_validate(r)  # every row is valid under the contract

    out = tmp_path / "findings.json"
    assert main(["scan-code", str(FIXTURE), "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8")) and capsys.readouterr().out == ""


def test_scan_code_extra_sources(capsys):
    assert main(["scan-code", str(FIXTURE)]) == 0
    assert "req.params.id" in capsys.readouterr().out  # tracked by default

    assert main(["scan-code", str(FIXTURE), "--source", "params"]) == 0
    out = capsys.readouterr().out
    assert "req.params.id" in out
    assert "req.body" not in out


def test_scan_code_missing_path(tmp_path, capsys):
    assert main(["scan-code", str(tmp_path / "nope")]) == 2
    assert "no such file" in capsys.readouterr().err


def test_prisma_map_cli(capsys):
    assert main(["prisma-map", str(FIXTURE.parent / "prisma_multi")]) == 0
    out, err = capsys.readouterr()
    assert "Contact.birthDate  -> crm.contacts.birth_date" in out
    assert "3 schema files, 2 models, 8 columns" in err


def test_prisma_map_cli_json_and_errors(tmp_path, capsys):
    assert main(["prisma-map", str(FIXTURE), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert {"model": "User", "field": "mobile", "column": "mobile_no"}.items() <= rows[3].items()
    assert main(["prisma-map", str(tmp_path)]) == 1
    assert main(["prisma-map", str(tmp_path / "missing")]) == 2


def test_scan_code_names_the_table_behind_each_prisma_write(capsys):
    assert main(["scan-code", str(FIXTURE)]) == 0
    assert "prisma.user.create model user -> table users" in capsys.readouterr().out
