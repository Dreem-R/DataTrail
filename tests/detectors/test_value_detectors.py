"""Each detector: values it must accept, and look-alikes it must reject."""

import pytest

from datatrail.detectors import Strength
from datatrail.detectors.checksums import gstin_check_char, verhoeff_check_digit
from datatrail.detectors.financial import bank_account, card
from datatrail.detectors.generic import dob, email, ip_address, pin_code
from datatrail.detectors.india import aadhaar, gstin, ifsc, mobile, pan, upi


def _aadhaar(body11: str) -> str:
    return body11 + verhoeff_check_digit(body11)


# ---------- Aadhaar ----------

VALID_AADHAAR = _aadhaar("23456789012")  # 234567890124


@pytest.mark.parametrize(
    "value",
    [
        VALID_AADHAAR,
        "2345 6789 0124",
        "2345-6789-0124",
        " 2345 6789 0124 ",
        _aadhaar("98765432101"),
    ],
)
def test_aadhaar_accepts_valid_numbers_in_common_formats(value):
    assert aadhaar(value) is Strength.STRONG


@pytest.mark.parametrize(
    "value",
    [
        "234567890123",  # wrong check digit
        _aadhaar("13456789012"),  # valid checksum but starts with 1
        _aadhaar("03456789012"),  # valid checksum but starts with 0
        "23456789012",  # 11 digits
        "2345678901245",  # 13 digits
        "XXXX XXXX 0124",  # masked Aadhaar is not a full Aadhaar
        "",
    ],
)
def test_aadhaar_rejects_look_alikes(value):
    assert aadhaar(value) is None


# ---------- PAN ----------


@pytest.mark.parametrize("value", ["ABCPE1234F", "abcpe1234f", "AAACR5055K", "AAAHU1234Z"])
def test_pan_accepts_valid_structure(value):
    assert pan(value) is Strength.MEDIUM


@pytest.mark.parametrize(
    "value",
    [
        "ABCDE1234F",  # 4th letter D is not a holder type (looks like a SKU)
        "ABCP1234F",  # too short
        "ABCPE12345",  # ends in a digit
        "1BCPE1234F",
    ],
)
def test_pan_rejects_look_alikes(value):
    assert pan(value) is None


# ---------- GSTIN ----------


@pytest.mark.parametrize("value", ["27AAPFU0939F1ZV", "29AAGCB7383J1Z4", "27aapfu0939f1zv"])
def test_gstin_accepts_valid(value):
    assert gstin(value) is Strength.STRONG


def test_gstin_rejects_wrong_check_char():
    assert gstin("27AAPFU0939F1ZA") is None


def test_gstin_rejects_unknown_state_code_even_with_correct_checksum():
    body = "40AAPFU0939F1Z"
    assert gstin(body + gstin_check_char(body)) is None


# ---------- IFSC ----------


@pytest.mark.parametrize("value", ["SBIN0001234", "HDFC0000001", "icic0ABC123"])
def test_ifsc_accepts_valid(value):
    assert ifsc(value) is Strength.MEDIUM


@pytest.mark.parametrize("value", ["SBIN1001234", "SBI00001234", "SBIN000123"])
def test_ifsc_rejects_invalid(value):
    assert ifsc(value) is None


# ---------- UPI ----------


def test_upi_known_handle_is_medium_unknown_is_weak():
    assert upi("ram.kumar@okaxis") is Strength.MEDIUM
    assert upi("9876543210@ybl") is Strength.MEDIUM
    assert upi("ram@somenewpsp") is Strength.WEAK


def test_upi_does_not_match_email():
    assert upi("ram@gmail.com") is None


# ---------- Mobile ----------


@pytest.mark.parametrize(
    "value", ["+91 98765 43210", "+919876543210", "09876543210", "919876543210"]
)
def test_mobile_with_prefix_is_medium(value):
    assert mobile(value) is Strength.MEDIUM


def test_bare_ten_digit_mobile_is_only_weak():
    assert mobile("9876543210") is Strength.WEAK
    assert mobile("(987) 654-3210") is Strength.WEAK


@pytest.mark.parametrize("value", ["5876543210", "987654321", "+1 415 555 0100", "98765432101"])
def test_mobile_rejects_invalid(value):
    assert mobile(value) is None


# ---------- Card ----------


@pytest.mark.parametrize(
    "value",
    ["4111111111111111", "4111 1111 1111 1111", "5555555555554444", "378282246310005"],
)
def test_card_accepts_luhn_valid_with_known_prefix(value):
    assert card(value) is Strength.STRONG


@pytest.mark.parametrize(
    "value",
    [
        "4111111111111112",  # Luhn fails
        "1234567812345670",  # Luhn passes, but no issuer starts with 1
        "1700000000000",  # 13-digit unix time in ms
        "411111111111",  # too short
    ],
)
def test_card_rejects_look_alikes(value):
    assert card(value) is None


# ---------- Bank account ----------


def test_bank_account_is_weak_by_length_only():
    assert bank_account("123456789") is Strength.WEAK
    assert bank_account("123456789012345678") is Strength.WEAK
    assert bank_account("12345678") is None
    assert bank_account("1234567890123456789") is None


# ---------- Email ----------


@pytest.mark.parametrize("value", ["ram@gmail.com", "a.b+tag@mail.co.in", "X_Y@sub.example.org"])
def test_email_accepts(value):
    assert email(value) is Strength.MEDIUM


@pytest.mark.parametrize("value", ["ram@okaxis", "ram@", "@gmail.com", "ram gmail.com"])
def test_email_rejects(value):
    assert email(value) is None


# ---------- PIN code, DOB, IP ----------


def test_pin_code():
    assert pin_code("560001") is Strength.WEAK
    assert pin_code("560 001") is Strength.WEAK
    assert pin_code("060001") is None
    assert pin_code("56000") is None


@pytest.mark.parametrize("value", ["1998-07-15", "15/07/1998", "15-07-1998", "15.07.1998"])
def test_dob_accepts_plausible_past_dates(value):
    assert dob(value) is Strength.WEAK


@pytest.mark.parametrize("value", ["2999-01-01", "1850-01-01", "31/02/1998", "not a date"])
def test_dob_rejects_implausible(value):
    assert dob(value) is None


@pytest.mark.parametrize("value", ["192.168.1.10", "8.8.8.8", "::1", "2001:db8::1"])
def test_ip_accepts(value):
    assert ip_address(value) is Strength.MEDIUM


@pytest.mark.parametrize("value", ["1.2.3", "999.1.1.1", "v1.2.3.4", "localhost"])
def test_ip_rejects(value):
    assert ip_address(value) is None
