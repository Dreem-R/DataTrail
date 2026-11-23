"""Column-name dictionary: guess the element from a column or field name.

Names are split into lowercase tokens ("custMobileNo" -> cust, mobile, no), and a
hint fires when one of an element's phrases appears as a contiguous run of
tokens. Matching on whole tokens, not substrings, keeps "company" from matching
"pan" and "shipping" from matching "pin".

Includes common Hinglish column names seen in Indian codebases (naam, pata,
janm_tithi, khata).
"""

import re

from datatrail.common.elements import Element

_P = tuple[str, ...]

PHRASES: dict[Element, tuple[_P, ...]] = {
    Element.AADHAAR: (
        ("aadhaar",), ("aadhar",), ("adhaar",), ("adhar",), ("aadhaarno",), ("aadharno",),
        ("uidai",), ("aadhaar", "number"),
    ),
    Element.PAN: (("pan",), ("panno",), ("pancard",), ("pan", "card"), ("pan", "number")),
    Element.GSTIN: (("gstin",), ("gst",), ("gstno",), ("gst", "number")),
    Element.IFSC: (("ifsc",), ("ifsccode",)),
    Element.UPI: (("upi",), ("vpa",), ("upiid",)),
    Element.MOBILE: (
        ("mobile",), ("mob",), ("mobileno",), ("phone",), ("phoneno",), ("ph",), ("phn",),
        ("cell",), ("msisdn",), ("whatsapp",), ("contact", "no"), ("contact", "number"),
    ),
    Element.BANK_ACCOUNT: (
        ("account", "no"), ("account", "number"), ("acc", "no"), ("ac", "no"), ("acct",),
        ("accno",), ("accountno",), ("bank", "account"), ("khata",), ("khata", "sankhya"),
    ),
    Element.CARD: (
        ("card", "no"), ("card", "number"), ("cardno",), ("ccnum",), ("cc", "number"),
        ("credit", "card"), ("debit", "card"),
    ),
    Element.EMAIL: (("email",), ("emailid",), ("mail",), ("e", "mail")),
    Element.NAME: (
        ("name",), ("naam",), ("fullname",), ("firstname",), ("lastname",), ("surname",),
        ("fname",), ("lname",), ("username",),
    ),
    Element.ADDRESS: (
        ("address",), ("addr",), ("street",), ("landmark",), ("locality",), ("pata",),
    ),
    Element.PIN_CODE: (
        ("pincode",), ("pin", "code"), ("postal", "code"), ("postcode",), ("zip",),
        ("zipcode",),
    ),
    Element.DOB: (
        ("dob",), ("date", "of", "birth"), ("birth", "date"), ("birthdate",), ("birthday",),
        ("janm", "tithi"), ("janam", "tithi"), ("janmtithi",),
    ),
    Element.IP_ADDRESS: (("ip",), ("ipaddress",), ("ip", "address"), ("remote", "addr")),
    Element.DEVICE_ID: (
        ("device", "id"), ("deviceid",), ("imei",), ("android", "id"), ("idfa",), ("gaid",),
        ("advertising", "id"), ("device", "token"),
    ),
}  # fmt: skip

# Qualifiers that mean `name` or `address` describes a thing, not a person.
_NOT_A_PERSON = frozenset(
    {
        "app", "bank", "branch", "brand", "category", "city", "column", "company", "country",
        "course", "domain", "event", "file", "host", "item", "mac", "org", "organisation",
        "organization", "plan", "product", "role", "scheme", "server", "shop", "state",
        "store", "table", "tag", "template", "wallet", "web",
    }
)  # fmt: skip
_PERSON_ONLY = {Element.NAME, Element.ADDRESS}

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])")


def tokenize(name: str) -> list[str]:
    """'custMobileNo' -> ['cust', 'mobile', 'no']; 'PAN_CARD-2' -> ['pan', 'card', '2']."""
    spaced = _CAMEL.sub(" ", name)
    return [t.lower() for t in _SPLIT.split(spaced) if t]


def _contains(tokens: list[str], phrase: _P) -> bool:
    n = len(phrase)
    return any(tuple(tokens[i : i + n]) == phrase for i in range(len(tokens) - n + 1))


def name_hints(column_name: str) -> list[Element]:
    """Elements this column or field name suggests, in dictionary order."""
    tokens = tokenize(column_name)
    hints = []
    for element, phrases in PHRASES.items():
        if not any(_contains(tokens, p) for p in phrases):
            continue
        if element in _PERSON_ONLY and _NOT_A_PERSON.intersection(tokens):
            continue
        hints.append(element)
    return hints
