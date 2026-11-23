"""Financial identifiers: payment card numbers and bank account numbers."""

import re

from datatrail.common.elements import Element
from datatrail.detectors.base import Strength, compact, detector
from datatrail.detectors.checksums import luhn_is_valid

# Issuer prefixes we accept: Visa 4, Mastercard 51-55 / 22-27, Amex 34/37,
# Diners 30/36/38, JCB 35, RuPay 60/65/81/82/508, Discover 6011/64/65, Maestro 50/56/6x.
_CARD_PREFIX = re.compile(r"4|5[0-6]|2[2-7]|3[045678]|6|8[12]")
_CARD = re.compile(r"\d{13,19}")


@detector(Element.CARD, "card_luhn")
def card(value: str) -> Strength | None:
    digits = compact(value)
    if _CARD.fullmatch(digits) and _CARD_PREFIX.match(digits) and luhn_is_valid(digits):
        return Strength.STRONG
    return None


# Indian bank account numbers are 9 to 18 digits with no common checksum, so a
# value alone proves very little. The column name has to do the work.
_BANK_ACCOUNT = re.compile(r"\d{9,18}")


@detector(Element.BANK_ACCOUNT, "bank_account_length")
def bank_account(value: str) -> Strength | None:
    return Strength.WEAK if _BANK_ACCOUNT.fullmatch(compact(value)) else None
