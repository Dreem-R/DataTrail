"""Canonical names for the personal-data elements DataTrail detects.

Every scanner, detector, rule and dashboard view uses these names. Adding one is
a contract change: update ROADMAP.md section 3 and get review from all owners.
"""

from enum import StrEnum


class Element(StrEnum):
    # India-specific identifiers (checksum or structure validated)
    AADHAAR = "AADHAAR"
    PAN = "PAN"
    GSTIN = "GSTIN"
    IFSC = "IFSC"
    UPI = "UPI"
    MOBILE = "MOBILE"

    # Financial
    BANK_ACCOUNT = "BANK_ACCOUNT"
    CARD = "CARD"

    # Generic personal data
    EMAIL = "EMAIL"
    NAME = "NAME"
    ADDRESS = "ADDRESS"
    PIN_CODE = "PIN_CODE"
    DOB = "DOB"
    IP_ADDRESS = "IP_ADDRESS"
    DEVICE_ID = "DEVICE_ID"
