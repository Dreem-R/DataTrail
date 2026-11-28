import importlib.util
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError

from datatrail.cli import main
from datatrail.common import Element, Finding

ROOT = Path(__file__).resolve().parents[1]


def _column_finding(**overrides):
    data = {
        "scan_id": str(uuid4()),
        "scanner": "db",
        "scanner_version": "0.1.0",
        "element": "AADHAAR",
        "confidence": 0.93,
        "location": {"kind": "column", "db": "app", "table": "users", "column": "aadhaar_no"},
        "evidence": {"sampled_rows": 500, "matches": 212, "validator": "verhoeff"},
    }
    data.update(overrides)
    return data


def test_column_finding_round_trips_through_json():
    finding = Finding.model_validate(_column_finding())
    again = Finding.model_validate_json(finding.model_dump_json())
    assert again == finding
    assert again.element is Element.AADHAAR
    assert again.location.schema_name == "public"


def test_code_sink_finding_is_accepted():
    finding = Finding.model_validate(
        _column_finding(
            scanner="code",
            element="MOBILE",
            location={
                "kind": "code_sink",
                "file": "src/routes/users.ts",
                "line": 42,
                "symbol": "logger.info",
                "sink_type": "logger",
            },
        )
    )
    assert finding.location.sink_type == "logger"


def test_raw_values_are_rejected():
    # The contract forbids extra fields so nobody can ship raw personal data.
    with pytest.raises(ValidationError):
        Finding.model_validate(_column_finding(value="2345 6789 0123"))


def test_unknown_element_is_rejected():
    with pytest.raises(ValidationError):
        Finding.model_validate(_column_finding(element="SSN"))


@pytest.mark.parametrize("confidence", [-0.1, 1.5])
def test_confidence_must_be_between_0_and_1(confidence):
    with pytest.raises(ValidationError):
        Finding.model_validate(_column_finding(confidence=confidence))


def test_committed_json_schema_is_up_to_date():
    script = ROOT / "scripts" / "export_schema.py"
    spec = importlib.util.spec_from_file_location("export_schema", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    committed = (ROOT / "schemas/finding.schema.json").read_text(encoding="utf-8")
    assert committed == module.render(), "Run `python scripts/export_schema.py` and commit."


def test_cli_stub_reports_not_implemented(capsys):
    assert main(["scan-logs"]) == 2
    assert "not implemented" in capsys.readouterr().err
