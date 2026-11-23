import json
import random

from datatrail.cli import main
from datatrail.common.elements import Element
from datatrail.detectors import classify, match_value
from datatrail.detectors.checksums import verhoeff_is_valid


def test_strongest_match_comes_first():
    matches = match_value("234567890124")
    assert [m.element for m in matches] == [Element.AADHAAR, Element.BANK_ACCOUNT]


def test_column_name_raises_confidence():
    without = classify("234567890124")[0]
    with_hint = classify("234567890124", column_name="aadhaar_no")[0]
    assert without.element == with_hint.element == Element.AADHAAR
    assert with_hint.confidence > without.confidence
    assert with_hint.name_hint and not without.name_hint


def test_order_id_that_passes_verhoeff_scores_below_a_real_aadhaar_column():
    # About 10% of order IDs pass Verhoeff. Without a matching column name they
    # must not reach the confidence of a value in an `aadhaar` column.
    rng = random.Random(1)
    order_id = next(
        s
        for s in (str(rng.randint(2 * 10**11, 10**12 - 1)) for _ in range(1000))
        if verhoeff_is_valid(s)
    )
    as_order = classify(order_id, column_name="order_id")[0]
    as_aadhaar = classify(order_id, column_name="aadhaar_no")[0]
    assert as_order.confidence < as_aadhaar.confidence


def test_weak_value_without_context_has_low_confidence():
    [result] = classify("560001")
    assert result.element == Element.PIN_CODE
    assert result.confidence < 0.3


def test_column_name_only():
    [result] = classify(column_name="pita_ka_naam")
    assert result.element == Element.NAME
    assert result.detector is None


def test_nothing_detected():
    assert classify("hello world") == []
    assert classify(column_name="created_at") == []


def test_cli_detect_text(capsys):
    assert main(["detect", "2345 6789 0124", "--column", "aadhaar_no"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("AADHAAR")
    assert "column name agrees" in out


def test_cli_detect_json(capsys):
    assert main(["detect", "27AAPFU0939F1ZV", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["element"] == "GSTIN"
    assert rows[0]["strength"] == "STRONG"


def test_cli_detect_no_match_exits_1(capsys):
    assert main(["detect", "hello"]) == 1
    assert "no personal data" in capsys.readouterr().out


def test_cli_detect_needs_input(capsys):
    assert main(["detect"]) == 2
