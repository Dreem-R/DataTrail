import random

import pytest

from datatrail.detectors.checksums import (
    gstin_check_char,
    luhn_check_digit,
    luhn_is_valid,
    verhoeff_check_digit,
    verhoeff_is_valid,
)

# Published test vectors, so we are not only testing our code against itself.


@pytest.mark.parametrize(("body", "check"), [("236", "3"), ("12345", "1")])
def test_verhoeff_known_vectors(body, check):
    assert verhoeff_check_digit(body) == check
    assert verhoeff_is_valid(body + check)


def test_verhoeff_catches_single_digit_errors_and_adjacent_swaps():
    good = "234567890124"
    assert verhoeff_is_valid(good)
    for i in range(len(good)):
        for d in "0123456789":
            if d != good[i]:
                assert not verhoeff_is_valid(good[:i] + d + good[i + 1 :])
    for i in range(len(good) - 1):
        if good[i] != good[i + 1]:
            swapped = good[:i] + good[i + 1] + good[i] + good[i + 2 :]
            assert not verhoeff_is_valid(swapped)


def test_about_one_in_ten_random_12_digit_numbers_pass_verhoeff():
    # This is why a checksum alone cannot tell an Aadhaar from an order ID.
    rng = random.Random(2026)
    n = 20_000
    passed = sum(verhoeff_is_valid(str(rng.randint(10**11, 10**12 - 1))) for _ in range(n))
    assert 0.09 < passed / n < 0.11


@pytest.mark.parametrize(
    "number",
    ["79927398713", "4111111111111111", "5555555555554444", "378282246310005", "6011111111111117"],
)
def test_luhn_known_valid_numbers(number):
    assert luhn_is_valid(number)


def test_luhn_check_digit_round_trip():
    assert luhn_check_digit("7992739871") == "3"
    assert not luhn_is_valid("4111111111111112")


@pytest.mark.parametrize("gstin", ["27AAPFU0939F1ZV", "29AAGCB7383J1Z4"])
def test_gstin_check_char_known_examples(gstin):
    assert gstin_check_char(gstin[:14]) == gstin[14]


@pytest.mark.parametrize("bad", ["", "12a4", " 123", "١٢٣"])
def test_digit_checks_reject_non_digits(bad):
    with pytest.raises(ValueError):
        verhoeff_is_valid(bad)
    with pytest.raises(ValueError):
        luhn_is_valid(bad)


def test_gstin_check_char_rejects_bad_input():
    with pytest.raises(ValueError):
        gstin_check_char("27AAPFU0939F1")
    with pytest.raises(ValueError):
        gstin_check_char("27AAPFU0939F1#")
