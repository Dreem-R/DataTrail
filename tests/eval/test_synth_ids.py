"""synth_ids.py vs datatrail.detectors: two independent implementations check each other.

If a test here fails, either the generator or the validator is wrong. Find out
which before "fixing" the test.
"""

import random
import re

import pytest
import synth_ids as ids

from datatrail.common.elements import Element
from datatrail.detectors import match_value
from datatrail.detectors.checksums import (
    gstin_check_char,
    luhn_check_digit,
    verhoeff_check_digit,
)

N = 1000


@pytest.fixture
def rng():
    return random.Random(1234)


def elements(value: str) -> set[Element]:
    return {m.element for m in match_value(value)}


# -- the check-digit code agrees with the detectors' own ------------------------


def test_verhoeff_matches_detectors(rng):
    for _ in range(N):
        payload = "".join(rng.choice("0123456789") for _ in range(rng.randint(1, 15)))
        assert ids.verhoeff_digit(payload) == verhoeff_check_digit(payload), payload


def test_verhoeff_known_vector():
    # Classic example from the Verhoeff literature: 236 -> check digit 3.
    assert ids.verhoeff_digit("236") == "3"
    assert ids.verhoeff_ok("2363")
    assert not ids.verhoeff_ok("2364")


def test_luhn_matches_detectors(rng):
    for _ in range(N):
        payload = "".join(rng.choice("0123456789") for _ in range(rng.randint(1, 18)))
        assert ids.luhn_digit(payload) == luhn_check_digit(payload), payload


def test_gstin_matches_detectors(rng):
    charset = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    for _ in range(N):
        first14 = "".join(rng.choice(charset) for _ in range(14))
        assert ids.gstin_digit(first14) == gstin_check_char(first14), first14


# -- every "valid" value is accepted by the right detector -------------------------

VALID = {
    Element.AADHAAR: lambda r: ids.aadhaar(r),
    Element.PAN: lambda r: ids.pan(r, "P", "Sharma"),
    Element.GSTIN: lambda r: ids.gstin(r),
    Element.IFSC: lambda r: ids.ifsc(r),
    Element.UPI: lambda r: ids.upi_id(r, "Asha", ids.mobile(r, "plain")),
    Element.MOBILE: lambda r: ids.mobile(r),
    Element.CARD: lambda r: ids.card_number(r),
    Element.BANK_ACCOUNT: lambda r: ids.bank_account(r, r.choice(list(ids.BANKS))),
    Element.PIN_CODE: lambda r: ids.pin_code(r),
}


@pytest.mark.parametrize("element", list(VALID), ids=str)
def test_valid_values_pass_detector(element, rng):
    for _ in range(N):
        value = VALID[element](rng)
        assert element in elements(value), value


def test_aadhaar_formats(rng):
    assert re.fullmatch(r"[2-9]\d{11}", ids.aadhaar(rng, spaced=False))
    assert re.fullmatch(r"[2-9]\d{3} \d{4} \d{4}", ids.aadhaar(rng, spaced=True))


def test_pan_uses_surname_initial(rng):
    assert ids.pan(rng, "P", "Iyer")[3:5] == "PI"


def test_gstin_embeds_pan(rng):
    pan = ids.pan(rng, "C")
    g = ids.gstin(rng, pan, state="29")
    assert g.startswith("29" + pan) and g[13] == "Z"


# -- look-alikes have the shape they are meant to imitate -------------------------


def test_order_ids_are_aadhaar_shaped_and_about_one_in_ten_pass(rng):
    values = [ids.order_id(rng) for _ in range(5000)]
    assert all(re.fullmatch(r"[2-9]\d{11}", v) for v in values)
    passing = sum(Element.AADHAAR in elements(v) for v in values) / len(values)
    assert 0.07 < passing < 0.13  # Verhoeff accepts 1 in 10 random numbers


def test_skus_match_the_pan_pattern(rng):
    assert all(Element.PAN in elements(ids.sku(rng)) for _ in range(N))


def test_app_versions_parse_as_ip_addresses(rng):
    assert all(Element.IP_ADDRESS in elements(ids.app_version(rng)) for _ in range(N))


def test_ten_digit_numbers_look_like_mobiles(rng):
    assert all(Element.MOBILE in elements(ids.customer_no(rng)) for _ in range(N))
    assert all(Element.MOBILE in elements(ids.ticket_no(rng)) for _ in range(N))


def test_same_seed_same_values():
    a, b = random.Random(7), random.Random(7)
    assert [ids.aadhaar(a) for _ in range(50)] == [ids.aadhaar(b) for _ in range(50)]
