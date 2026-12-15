"""Decide whether a name in frontend code or a schema means personal data.

Builds on the shared column-name dictionary (`datatrail.detectors.names`) and adds
the context that browser code needs: `emailError` is not an email, `category.name`
is not a person, and `phoneIcon` is a picture.
"""

from functools import lru_cache

from datatrail.common.elements import Element
from datatrail.detectors.names import name_hints, tokenize

# A name with one of these words describes something about the data, not the data.
_NOT_A_VALUE = frozenset(
    [
        "error",
        "errors",
        "err",
        "valid",
        "invalid",
        "validation",
        "validated",
        "regex",
        "pattern",
        "schema",
        "placeholder",
        "label",
        "input",
        "ref",
        "icon",
        "template",
        "count",
        "sent",
        "verified",
        "verify",
        "show",
        "shown",
        "is",
        "has",
        "can",
        "should",
        "toggle",
        "visible",
        "hidden",
        "masked",
        "mask",
        "hash",
        "hashed",
        "encrypted",
        "encrypt",
        "digest",
        "link",
        "url",
        "href",
        "button",
        "btn",
        "type",
        "types",
        "format",
        "formatted",
        "loading",
        "open",
        "dialog",
        "modal",
        "tab",
        "field",
        "fields",
        "column",
        "columns",
        "enabled",
        "disabled",
        "required",
        "exists",
        "taken",
        "available",
        "confirm",
        "confirmed",
        "subject",
        "provider",
        "service",
        "client",
        "sender",
        "from",
        "config",
        "key",
        "keys",
        "option",
        "options",
        "status",
        "step",
        "index",
        "idx",
        "size",
        "length",
        "color",
        "class",
        "style",
        "variant",
        "handler",
        "change",
        "submit",
        "opt",
        "otp",
        "code",
        "codes",
        "prefix",
        "suffix",
        "domain",
        "notification",
        "notifications",
        "preference",
        "preferences",
        "marketing",
        "queue",
        "job",
        "list",
        "total",
        "max",
        "min",
        "api",
        "secret",
        "webhook",
        "rate",
        "percent",
        "iv",
        "salt",
        "nonce",
    ]
)
# ...unless the whole phrase is itself an identifier: ifsc_code, pin_code.
_CODE_IS_FINE = frozenset({Element.IFSC, Element.PIN_CODE})

# Words that make a bare `name` a person's name.
_PEOPLE = frozenset(
    [
        "user",
        "users",
        "profile",
        "profiles",
        "customer",
        "customers",
        "patient",
        "patients",
        "member",
        "members",
        "student",
        "students",
        "author",
        "owner",
        "contact",
        "contacts",
        "person",
        "people",
        "employee",
        "employees",
        "parent",
        "parents",
        "child",
        "children",
        "guardian",
        "applicant",
        "borrower",
        "lead",
        "leads",
        "client",
        "clients",
        "tenant",
        "tenants",
        "teacher",
        "teachers",
        "tutor",
        "doctor",
        "doctors",
        "driver",
        "drivers",
        "candidate",
        "candidates",
        "guest",
        "guests",
        "account",
        "accounts",
        "participant",
        "participants",
        "attendee",
        "attendees",
        "booking",
        "bookings",
        "form",
        "values",
        "sender",
        "recipient",
        "nominee",
        "spouse",
        "father",
        "mother",
        "signup",
        "registration",
        "subscriber",
        "subscribers",
        "worker",
        "workers",
        "staff",
        "buyer",
        "seller",
        "agent",
        "agents",
    ]
)
_NAME_WORDS = frozenset(
    [
        "full",
        "first",
        "last",
        "middle",
        "sur",
        "student",
        "customer",
        "patient",
        "father",
        "mother",
        "parent",
        "guardian",
        "spouse",
        "nominee",
        "contact",
        "person",
        "holder",
        "applicant",
        "employee",
        "member",
        "user",
        "child",
        "display",
        "legal",
        "borrower",
        "lead",
        "fullname",
        "firstname",
        "lastname",
        "surname",
        "fname",
        "lname",
        "naam",
        "username",
        "beneficiary",
        "doctor",
        "driver",
        "guest",
    ]
)


# The phone number of a hospital or the address of a shop is not about a person...
_PLACES = frozenset(
    [
        "store",
        "stores",
        "shop",
        "shops",
        "hospital",
        "hospitals",
        "clinic",
        "clinics",
        "school",
        "schools",
        "college",
        "colleges",
        "university",
        "universities",
        "company",
        "companies",
        "organisation",
        "organisations",
        "organization",
        "organizations",
        "org",
        "orgs",
        "branch",
        "branches",
        "locality",
        "localities",
        "city",
        "cities",
        "area",
        "areas",
        "venue",
        "venues",
        "restaurant",
        "restaurants",
        "hotel",
        "hotels",
        "warehouse",
        "warehouses",
        "outlet",
        "outlets",
        "centre",
        "centres",
        "center",
        "centers",
        "institution",
        "institutions",
    ]
)
# ...and these have display names of their own.
_THINGS = frozenset(
    [
        "segment",
        "segments",
        "population",
        "populations",
        "group",
        "groups",
        "role",
        "roles",
        "permission",
        "permissions",
        "category",
        "categories",
        "product",
        "products",
        "plan",
        "plans",
        "feature",
        "features",
        "tag",
        "tags",
        "badge",
        "badges",
        "service",
        "services",
        "course",
        "courses",
        "item",
        "items",
    ]
)
_ABOUT_A_PLACE = frozenset(
    {Element.NAME, Element.ADDRESS, Element.PIN_CODE, Element.MOBILE, Element.EMAIL}
)


def _not_a_person(element: Element, tokens: list[str], context: str) -> bool:
    if set(tokens) & _PEOPLE - {"contact"}:
        return False
    if element in _ABOUT_A_PLACE and set(tokens) & _PLACES:
        return True
    # the last word says what a table holds: `shop_orders` is orders, not shops
    head = (tokenize(context) or [""])[-1]
    if element in _ABOUT_A_PLACE and head in _PLACES:
        return True
    if set(tokens) & {"support", "privacy", "helpdesk", "noreply"}:  # the company's own inbox
        return element in _ABOUT_A_PLACE
    return element is Element.NAME and head in _THINGS


@lru_cache(maxsize=20_000)
def elements_for(name: str, context: str = "") -> tuple[Element, ...]:
    """Elements a field, variable or column name stands for. `context` is its table or object."""
    if not name or len(name) > 60 or (name.isupper() and "_" in name):  # a CONSTANT
        return ()
    hints = name_hints(name)
    if not hints:
        return ()
    tokens = tokenize(name)
    extra = set(tokens) & _NOT_A_VALUE
    out = []
    for element in hints:
        if extra and not (extra <= {"code", "codes"} and element in _CODE_IS_FINE):
            continue
        if element is Element.NAME and not _is_person(tokens, context):
            continue
        if _not_a_person(element, tokens, context):
            continue
        if element is Element.ADDRESS and set(tokens) & {"ip", "mac"}:
            continue
        # an `ip` buried in a longer name is usually something else
        if element is Element.IP_ADDRESS and tokens[-1] not in {"ip", "address", "addr"}:
            continue
        out.append(element)
    return tuple(out)


def _is_person(tokens: list[str], context: str) -> bool:
    if tokens != ["name"]:
        return bool(set(tokens) & _NAME_WORDS)
    return bool(set(tokenize(context)) & _PEOPLE)


LABELS: dict[Element, str] = {
    Element.AADHAAR: "Aadhaar number",
    Element.PAN: "PAN",
    Element.BANK_ACCOUNT: "Bank account",
    Element.CARD: "Card number",
    Element.UPI: "UPI ID",
    Element.MOBILE: "Mobile number",
    Element.EMAIL: "Email",
    Element.DOB: "Date of birth",
    Element.ADDRESS: "Address",
    Element.NAME: "Name",
    Element.PIN_CODE: "PIN code",
    Element.IFSC: "IFSC code",
    Element.GSTIN: "GSTIN",
    Element.IP_ADDRESS: "IP address",
    Element.DEVICE_ID: "Device ID",
}

# Our own ranking (the Act has no "sensitive" category): what hurts most if a stranger has it.
IDENTITY = frozenset(
    {Element.AADHAAR, Element.PAN, Element.BANK_ACCOUNT, Element.CARD, Element.UPI}
)
CONTACT = frozenset({Element.MOBILE, Element.EMAIL, Element.ADDRESS, Element.DOB})
ORDER = list(LABELS)


def rank(element: Element) -> int:
    """0 identity and money, 1 contact details, 2 everything else."""
    return 0 if element in IDENTITY else 1 if element in CONTACT else 2


def sort_elements(elements) -> list[Element]:
    return sorted(set(elements), key=ORDER.index)
