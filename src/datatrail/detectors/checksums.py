"""Check-digit algorithms used by Indian and financial identifiers.

- Verhoeff: Aadhaar's 12th digit. Catches every single-digit error and every
  swap of adjacent digits.
- Luhn (mod 10): payment card numbers.
- GSTIN (Luhn mod 36): the 15th character of a GSTIN.

A check digit is not proof that a number is real. About 1 in 10 random 12-digit
numbers pass Verhoeff by chance, which is why detectors also use column names.
"""

# Verhoeff tables. _D is the multiplication table of the dihedral group D5,
# _P is the position-dependent permutation, _INV holds the group inverses.
_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def _require_digits(number: str) -> None:
    if not number or not number.isascii() or not number.isdigit():
        raise ValueError(f"expected a non-empty string of digits, got {number!r}")


def verhoeff_is_valid(number: str) -> bool:
    """True if the last digit of `number` is a correct Verhoeff check digit."""
    _require_digits(number)
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(number: str) -> str:
    """The Verhoeff check digit to append to `number`."""
    _require_digits(number)
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def _luhn_sum(number: str, double_first: bool) -> int:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if (i % 2 == 0) == double_first:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total


def luhn_is_valid(number: str) -> bool:
    """True if `number` (check digit included) passes the Luhn mod-10 check."""
    _require_digits(number)
    return _luhn_sum(number, double_first=False) % 10 == 0


def luhn_check_digit(number: str) -> str:
    """The Luhn check digit to append to `number`."""
    _require_digits(number)
    return str((10 - _luhn_sum(number, double_first=True) % 10) % 10)


_GSTIN_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_check_char(first14: str) -> str:
    """The 15th character of a GSTIN, computed from its first 14 (Luhn mod 36)."""
    if len(first14) != 14:
        raise ValueError(f"expected 14 characters, got {len(first14)}")
    total = 0
    for i, ch in enumerate(first14.upper()):
        value = _GSTIN_CHARSET.find(ch)
        if value < 0:
            raise ValueError(f"invalid GSTIN character {ch!r}")
        product = value * (2 if i % 2 else 1)
        total += product // 36 + product % 36
    return _GSTIN_CHARSET[(36 - total % 36) % 36]
