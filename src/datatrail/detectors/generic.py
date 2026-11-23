"""Generic personal data: email, PIN code, date of birth, IP address.

NAME, ADDRESS and DEVICE_ID have no reliable value pattern. They are found by
column name (see names.py) and, for free text, by NER later.
"""

import ipaddress
import re
from datetime import date, datetime

from datatrail.common.elements import Element
from datatrail.detectors.base import Strength, detector

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


@detector(Element.EMAIL, "email_pattern")
def email(value: str) -> Strength | None:
    return Strength.MEDIUM if _EMAIL.fullmatch(value.strip()) else None


# Indian PIN code: 6 digits, first digit 1-9. Any 6-digit number fits, so WEAK.
_PIN_CODE = re.compile(r"[1-9]\d{5}")


@detector(Element.PIN_CODE, "pin_code_in")
def pin_code(value: str) -> Strength | None:
    return Strength.WEAK if _PIN_CODE.fullmatch(value.strip().replace(" ", "")) else None


# Any plausible past date could be a DOB, so this is WEAK. Only a column name
# like `dob` or `janm_tithi` makes it convincing.
_DATE_FORMATS = ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%d.%m.%Y", "%Y/%m/%d")
_EARLIEST_DOB = date(1900, 1, 1)


@detector(Element.DOB, "date_plausible_dob")
def dob(value: str) -> Strength | None:
    v = value.strip()
    for fmt in _DATE_FORMATS:
        try:
            parsed = datetime.strptime(v, fmt).date()
        except ValueError:
            continue
        return Strength.WEAK if _EARLIEST_DOB <= parsed <= date.today() else None
    return None


@detector(Element.IP_ADDRESS, "ip_address")
def ip_address(value: str) -> Strength | None:
    v = value.strip()
    # Version strings like "1.2.3.4" also parse, so an IPv4 address alone is MEDIUM.
    if v.count(".") != 3 and ":" not in v:
        return None
    try:
        ipaddress.ip_address(v)
    except ValueError:
        return None
    return Strength.MEDIUM
