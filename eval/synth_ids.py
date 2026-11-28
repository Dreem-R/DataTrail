"""Synthetic Indian identifiers: valid numbers and the look-alikes that trip scanners up.

This module deliberately does NOT import `datatrail.detectors`. The check-digit
code here is written separately from the validators in
`src/datatrail/detectors/checksums.py`, in a different style (Verhoeff is built
from the dihedral group rules instead of lookup tables). The two then test each
other: every "valid" number made here must pass the detectors, and the
detectors must agree with these generators. A bug on either side shows up as a
disagreement in `tests/eval/test_synth_ids.py` and in the seed report.

Standard library only, so CI can run the tests without Faker or Postgres.
Every function takes a `random.Random`, so a fixed seed gives the same data.

None of these numbers belong to real people. They are random values that
happen to have the right shape and check digit.
"""

from __future__ import annotations

import random
import string
from datetime import datetime

# ---------------------------------------------------------------------------
# Check digits, implemented independently of datatrail.detectors.checksums
# ---------------------------------------------------------------------------


def _d5(a: int, b: int) -> int:
    """Multiply two elements of the dihedral group D5.

    0-4 are rotations r^k, 5-9 are reflections s*r^k. The rules are
    r^a r^b = r^(a+b), r^a s r^b = s r^(b-a), s r^a r^b = s r^(a+b),
    s r^a s r^b = r^(b-a), with exponents mod 5. This yields the Verhoeff
    multiplication table without hard-coding it.
    """
    if a < 5 and b < 5:
        return (a + b) % 5
    if a < 5:
        return 5 + (a + b) % 5
    if b < 5:
        return 5 + (a - b) % 5
    return (a - b) % 5


def _d5_inverse(a: int) -> int:
    return (5 - a) % 5 if a < 5 else a  # reflections are their own inverse


# Verhoeff's position permutation is one fixed permutation applied i times.
_SIGMA = (1, 5, 7, 6, 2, 8, 3, 0, 9, 4)


def _sigma_power(i: int, digit: int) -> int:
    for _ in range(i % 8):  # sigma has order 8
        digit = _SIGMA[digit]
    return digit


def verhoeff_digit(payload: str) -> str:
    """Verhoeff check digit for a string of digits."""
    c = 0
    for i, ch in enumerate(reversed(payload), start=1):
        c = _d5(c, _sigma_power(i, int(ch)))
    return str(_d5_inverse(c))


def verhoeff_ok(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _d5(c, _sigma_power(i, int(ch)))
    return c == 0


def luhn_digit(payload: str) -> str:
    """Luhn (mod 10) check digit for a string of digits."""
    total = 0
    for i, ch in enumerate(reversed(payload)):
        d = int(ch) * (2 if i % 2 == 0 else 1)
        total += d - 9 if d > 9 else d
    return str(-total % 10)


_B36 = string.digits + string.ascii_uppercase


def gstin_digit(first14: str) -> str:
    """15th GSTIN character: Luhn mod 36 over the first 14 characters."""
    total = 0
    for i, ch in enumerate(first14):
        quotient, remainder = divmod(_B36.index(ch) * (1 + i % 2), 36)
        total += quotient + remainder
    return _B36[-total % 36]


# ---------------------------------------------------------------------------
# Valid identifiers
# ---------------------------------------------------------------------------


def _digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(n))


def aadhaar(rng: random.Random, spaced: bool | None = None) -> str:
    """12 digits, first digit 2-9, Verhoeff check digit. Often written '2345 6789 0124'."""
    number = rng.choice("23456789") + _digits(rng, 10)
    number += verhoeff_digit(number)
    if spaced is None:
        spaced = rng.random() < 0.4
    return f"{number[:4]} {number[4:8]} {number[8:]}" if spaced else number


# 4th PAN letter: P person, C company, F firm, H HUF, T trust, ...
def pan(rng: random.Random, holder: str = "P", surname: str | None = None) -> str:
    """AAAAA9999A. For a person the 5th letter is the surname initial."""
    letters = string.ascii_uppercase
    fifth = (surname or "")[:1].upper()
    if fifth not in letters or not fifth:
        fifth = rng.choice(letters)
    return (
        "".join(rng.choice(letters) for _ in range(3))
        + holder
        + fifth
        + f"{rng.randint(1, 9999):04d}"
        + rng.choice(letters)
    )


# GST state codes 01-38 (01 Jammu & Kashmir ... 27 Maharashtra, 29 Karnataka ...).
GST_STATE_CODES = [f"{n:02d}" for n in range(1, 39)]


def gstin(rng: random.Random, pan_no: str | None = None, state: str | None = None) -> str:
    """State code + PAN + entity number + 'Z' + mod-36 check character."""
    pan_no = pan_no or pan(rng, holder=rng.choice("CFP"))
    state = state or rng.choice(GST_STATE_CODES)
    entity = rng.choice("1111112345")  # most businesses have only registration 1
    first14 = state + pan_no + entity + "Z"
    return first14 + gstin_digit(first14)


# Real bank codes. Account lengths are typical for each bank, not exact rules.
BANKS = {
    "SBIN": 11,  # State Bank of India
    "HDFC": 14,
    "ICIC": 12,  # 12 digits: can pass Verhoeff by chance, a deliberate hard case
    "UTIB": 15,  # Axis
    "KKBK": 14,  # Kotak
    "PUNB": 16,
    "BARB": 14,  # Bank of Baroda
    "CNRB": 13,  # Canara
    "YESB": 15,
    "IDIB": 10,  # Indian Bank
}


def ifsc(rng: random.Random, bank: str | None = None) -> str:
    """4-letter bank code, '0', 6-character branch code."""
    bank = bank or rng.choice(list(BANKS))
    return f"{bank}0{_digits(rng, 6)}"


def bank_account(rng: random.Random, bank: str) -> str:
    n = BANKS[bank]
    return rng.choice("123456789") + _digits(rng, n - 1)


UPI_HANDLES = ["okaxis", "oksbi", "okhdfcbank", "okicici", "ybl", "ibl", "axl", "paytm", "upi"]


def upi_id(rng: random.Random, first: str, mobile_no: str | None = None) -> str:
    """name@psp or 98xxxxxxxx@psp, with a real PSP handle."""
    if mobile_no and rng.random() < 0.4:
        local = mobile_no[-10:]
    else:
        local = first.lower() + rng.choice(["", ".", "_"]) + _digits(rng, rng.choice([2, 3, 4]))
    return f"{local}@{rng.choice(UPI_HANDLES)}"


def mobile(rng: random.Random, style: str | None = None) -> str:
    """Indian mobile, first digit 6-9, in the formats people actually type."""
    number = rng.choice("6789") + _digits(rng, 9)
    style = style or rng.choices(["plain", "+91", "+91 ", "0", "91"], [50, 20, 15, 10, 5])[0]
    return number if style == "plain" else style + number


# (prefix, total length). Visa, Mastercard, RuPay.
_CARD_PREFIXES = [("4", 16), ("51", 16), ("53", 16), ("55", 16), ("60", 16), ("65", 16)]


def card_number(rng: random.Random, spaced: bool | None = None) -> str:
    prefix, length = rng.choice(_CARD_PREFIXES)
    payload = prefix + _digits(rng, length - len(prefix) - 1)
    number = payload + luhn_digit(payload)
    if spaced is None:
        spaced = rng.random() < 0.3
    return " ".join(number[i : i + 4] for i in range(0, length, 4)) if spaced else number


def pin_code(rng: random.Random) -> str:
    """6-digit Indian PIN code. First digit is the postal zone, 1-8 (9 is the Army Postal Service).

    Faker's en_IN postcodes can start with 0, which no Indian PIN does.
    """
    return rng.choice("12345678") + _digits(rng, 5)


def device_id(rng: random.Random) -> str:
    """Android ID (16 hex) or an iOS identifierForVendor (UUID)."""
    if rng.random() < 0.7:
        return "".join(rng.choice("0123456789abcdef") for _ in range(16))
    h = "".join(rng.choice("0123456789ABCDEF") for _ in range(32))
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-{h[16:20]}-{h[20:]}"


# ---------------------------------------------------------------------------
# Look-alikes (hard negatives): not personal data, but shaped like it
# ---------------------------------------------------------------------------


def order_id(rng: random.Random) -> str:
    """12 digits starting 2-9, exactly Aadhaar's shape. About 1 in 10 pass Verhoeff."""
    return rng.choice("23456789") + _digits(rng, 11)


def invoice_no(rng: random.Random, when: datetime, seq: int) -> str:
    """YYYYMMDD + 4-digit sequence: 12 digits starting with 2, so Aadhaar-shaped."""
    return when.strftime("%Y%m%d") + f"{seq % 10000:04d}"


def utr_no(rng: random.Random, when: datetime) -> str:
    """UPI RRN style: last year digit, day of year, hour, 6-digit sequence (12 digits)."""
    return f"{when.year % 10}{when.timetuple().tm_yday:03d}{when.hour:02d}{_digits(rng, 6)}"


_SKU_CATEGORIES = ["MOB", "ELC", "HOM", "APP", "BKS", "TOY", "GRC", "SPT"]


def sku(rng: random.Random) -> str:
    """Category + 'P'(roduct) + brand letter + 4 digits + variant letter.

    Matches the PAN pattern exactly, e.g. MOBPS1234B.
    """
    return (
        rng.choice(_SKU_CATEGORIES)
        + "P"
        + rng.choice(string.ascii_uppercase)
        + f"{rng.randint(1, 9999):04d}"
        + rng.choice(string.ascii_uppercase)
    )


def customer_no(rng: random.Random) -> str:
    """10-digit loyalty/customer number starting 6-9: shaped like a bare mobile number."""
    return rng.choice("6789") + _digits(rng, 9)


def ticket_no(rng: random.Random) -> str:
    """10-digit support ticket number starting 6-9: another mobile look-alike."""
    return rng.choice("6789") + _digits(rng, 9)


def app_version(rng: random.Random) -> str:
    """Four-part version string like 4.12.1.3, which parses as an IPv4 address."""
    return f"{rng.randint(3, 5)}.{rng.randint(0, 24)}.{rng.randint(0, 9)}.{rng.randint(0, 99)}"
