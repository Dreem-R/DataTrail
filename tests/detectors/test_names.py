import pytest

from datatrail.common.elements import Element
from datatrail.detectors.names import name_hints, tokenize


@pytest.mark.parametrize(
    ("name", "tokens"),
    [
        ("custMobileNo", ["cust", "mobile", "no"]),
        ("PAN_CARD-2", ["pan", "card", "2"]),
        ("IFSCCode", ["ifsc", "code"]),
        ("mobile2", ["mobile", "2"]),
        ("user.email_id", ["user", "email", "id"]),
    ],
)
def test_tokenize(name, tokens):
    assert tokenize(name) == tokens


@pytest.mark.parametrize(
    ("name", "element"),
    [
        ("aadhaar_no", Element.AADHAAR),
        ("aadharNumber", Element.AADHAAR),
        ("pan_card", Element.PAN),
        ("PANCard", Element.PAN),
        ("gstin", Element.GSTIN),
        ("IFSCCode", Element.IFSC),
        ("upi_id", Element.UPI),
        ("custMobileNo", Element.MOBILE),
        ("cust_ph", Element.MOBILE),
        ("email_id", Element.EMAIL),
        ("account_no", Element.BANK_ACCOUNT),
        ("card_number", Element.CARD),
        ("full_name", Element.NAME),
        ("user_name", Element.NAME),
        ("shipping_address", Element.ADDRESS),
        ("pin_code", Element.PIN_CODE),
        ("dateOfBirth", Element.DOB),
        ("client_ip", Element.IP_ADDRESS),
        ("device_id", Element.DEVICE_ID),
        # Hinglish
        ("pita_ka_naam", Element.NAME),
        ("ghar_ka_pata", Element.ADDRESS),
        ("janm_tithi", Element.DOB),
        ("khata_sankhya", Element.BANK_ACCOUNT),
    ],
)
def test_name_hints_find_element(name, element):
    assert element in name_hints(name)


@pytest.mark.parametrize(
    "name",
    [
        "company",  # contains "pan" as a substring, not a token
        "shipping_method",  # contains "pin"
        "pin",  # could be an ATM PIN, not a PIN code
        "product_name",
        "file_name",
        "bank_name",
        "company_address",
        "mac_address",
        "created_at",
        "order_id",
    ],
)
def test_name_hints_ignore_non_personal_columns(name):
    assert name_hints(name) == []
