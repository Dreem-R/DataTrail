import random

import pytest

from datatrail.common.elements import Element
from datatrail.detectors.checksums import verhoeff_check_digit, verhoeff_is_valid
from datatrail.scanner.db.scoring import score_column

RNG = random.Random(42)


def aadhaar() -> str:
    body = str(RNG.randint(2 * 10**10, 10**11 - 1))
    return body + verhoeff_check_digit(body)


def by_element(scores):
    return {s.element: s for s in scores}


def test_aadhaar_column_with_matching_name():
    [s] = score_column("aadhaar_no", [aadhaar() for _ in range(200)])
    assert s.element is Element.AADHAAR
    assert s.confidence == pytest.approx(0.98)
    assert (s.examined, s.matches, s.detector, s.name_hint) == (200, 200, "aadhaar_verhoeff", True)


def test_aadhaar_values_under_a_neutral_name_still_score_high():
    scores = by_element(score_column("col_7", [aadhaar() for _ in range(200)]))
    assert scores[Element.AADHAAR].confidence == pytest.approx(0.85)
    assert Element.BANK_ACCOUNT not in scores  # WEAK, unhinted: 0.15 < 0.3


def test_order_id_column_is_not_flagged_as_aadhaar():
    order_ids = [str(RNG.randint(2 * 10**11, 10**12 - 1)) for _ in range(500)]
    pass_rate = sum(verhoeff_is_valid(v) for v in order_ids) / len(order_ids)
    assert 0.05 < pass_rate < 0.15  # some do pass the checksum...

    assert score_column("order_id", order_ids) == []  # ...but the column does not
    [low] = [s for s in score_column("order_id", order_ids, 0.0) if s.element is Element.AADHAAR]
    assert low.confidence == pytest.approx(0.85 * pass_rate, abs=1e-3)


def test_hashed_values_in_a_named_column_are_flagged_by_name():
    hashed = [f"{RNG.getrandbits(256):064x}" for _ in range(50)]
    [s] = score_column("aadhaar_number", hashed)
    assert (s.element, s.confidence, s.matches, s.detector) == (Element.AADHAAR, 0.5, 0, None)


def test_all_null_column_with_personal_name():
    [s] = score_column("email", [None, None, "  "])
    assert (s.element, s.examined, s.confidence) == (Element.EMAIL, 0, 0.5)


def test_name_hint_never_lowers_confidence():
    # 10% valid mobiles in a `phone` column: value score 0.075, but the name keeps it at 0.5.
    values = ["9876543210"] * 10 + ["n/a"] * 90
    [s] = score_column("phone", values)
    assert s.confidence == 0.5 and s.matches == 10


def test_mixed_column_scores_by_pass_rate():
    values = [f"user{i}@mail.com" for i in range(50)] + ["n/a"] * 50
    [s] = score_column("contact", values)
    assert s.element is Element.EMAIL
    assert s.confidence == pytest.approx(0.65 * 0.5)


def test_bare_ten_digit_ids_without_a_hint_are_ignored():
    assert (
        score_column("ref_no", [str(RNG.randint(6 * 10**9, 10**10 - 1)) for _ in range(100)]) == []
    )


def test_mobile_and_pin_code_columns():
    mobiles = [str(RNG.randint(6 * 10**9, 10**10 - 1)) for _ in range(100)]
    assert by_element(score_column("mob_no", mobiles))[Element.MOBILE].confidence == 0.75
    pins = [str(RNG.randint(110001, 855999)) for _ in range(100)]
    assert by_element(score_column("pincode", pins))[Element.PIN_CODE].confidence == 0.75


def test_results_sorted_by_confidence():
    values = [aadhaar() for _ in range(100)]
    scores = score_column("account_no", values, 0.0)
    assert [s.confidence for s in scores] == sorted((s.confidence for s in scores), reverse=True)
