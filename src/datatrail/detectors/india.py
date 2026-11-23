"""India-specific identifiers: Aadhaar, PAN, GSTIN, IFSC, UPI ID, mobile number."""

import re

from datatrail.common.elements import Element
from datatrail.detectors.base import Strength, compact, detector
from datatrail.detectors.checksums import gstin_check_char, verhoeff_is_valid

# Aadhaar: 12 digits, never starting with 0 or 1, last digit is a Verhoeff check digit.
_AADHAAR = re.compile(r"[2-9]\d{11}")


@detector(Element.AADHAAR, "aadhaar_verhoeff")
def aadhaar(value: str) -> Strength | None:
    digits = compact(value)
    if _AADHAAR.fullmatch(digits) and verhoeff_is_valid(digits):
        return Strength.STRONG
    return None


# PAN: AAAAA9999A. The 4th letter is the holder type:
# P person, C company, H HUF, F firm, A AOP, T trust, B body of individuals,
# L local authority, J artificial juridical person, G government, E LLP.
# The last letter is a check character, but its algorithm is not public, so we
# can only check structure.
PAN_HOLDER_TYPES = "PCHFATBLJGE"
_PAN = re.compile(rf"[A-Z]{{3}}[{PAN_HOLDER_TYPES}][A-Z]\d{{4}}[A-Z]")


@detector(Element.PAN, "pan_structure")
def pan(value: str) -> Strength | None:
    return Strength.MEDIUM if _PAN.fullmatch(value.strip().upper()) else None


# GSTIN: 2-digit state code + PAN + entity number + 'Z' + check character.
# State codes run 01-38, plus 97 (other territory) and 99 (centre jurisdiction).
_GSTIN = re.compile(rf"(\d{{2}})([A-Z]{{3}}[{PAN_HOLDER_TYPES}][A-Z]\d{{4}}[A-Z])[1-9A-Z]Z[0-9A-Z]")
_GST_STATE_CODES = {f"{n:02d}" for n in range(1, 39)} | {"97", "99"}


@detector(Element.GSTIN, "gstin_checksum")
def gstin(value: str) -> Strength | None:
    v = value.strip().upper()
    m = _GSTIN.fullmatch(v)
    if m and m.group(1) in _GST_STATE_CODES and gstin_check_char(v[:14]) == v[14]:
        return Strength.STRONG
    return None


# IFSC: 4-letter bank code, a literal 0, then a 6-character branch code.
_IFSC = re.compile(r"[A-Z]{4}0[A-Z0-9]{6}")


@detector(Element.IFSC, "ifsc_structure")
def ifsc(value: str) -> Strength | None:
    return Strength.MEDIUM if _IFSC.fullmatch(value.strip().upper()) else None


# UPI ID (VPA): user@handle. Unlike an email, the handle has no dot.
# A known PSP handle makes it MEDIUM; an unknown handle is only WEAK.
KNOWN_UPI_HANDLES = frozenset(
    {
        "apl", "axisbank", "axl", "barodampay", "boi", "cnrb", "fbl", "freecharge",
        "hdfcbank", "hsbc", "ibl", "icici", "idbi", "idfcbank", "idfcfirst", "ikwik",
        "indus", "jio", "jupiteraxis", "kotak", "kbl", "naviaxis", "okaxis",
        "okhdfcbank", "okicici", "oksbi", "paytm", "pnb", "ptaxis", "pthdfc", "ptsbi",
        "ptyes", "rbl", "sbi", "slice", "upi", "waaxis", "wahdfcbank", "waicici",
        "wasbi", "yapl", "ybl", "yesbank",
    }
)  # fmt: skip
_UPI = re.compile(r"[A-Za-z0-9._-]{2,256}@([A-Za-z]{2,64})")


@detector(Element.UPI, "upi_vpa")
def upi(value: str) -> Strength | None:
    m = _UPI.fullmatch(value.strip())
    if not m:
        return None
    return Strength.MEDIUM if m.group(1).lower() in KNOWN_UPI_HANDLES else Strength.WEAK


# Indian mobile: 10 digits starting 6-9, optionally prefixed by +91, 91 or 0.
# A bare 10-digit number is WEAK, because many IDs look the same. With an
# explicit country or trunk prefix it is MEDIUM.
_MOBILE = re.compile(r"(\+91|91|0)?([6-9]\d{9})")


@detector(Element.MOBILE, "mobile_in")
def mobile(value: str) -> Strength | None:
    m = _MOBILE.fullmatch(compact(value, " -()"))
    if not m:
        return None
    return Strength.MEDIUM if m.group(1) else Strength.WEAK
