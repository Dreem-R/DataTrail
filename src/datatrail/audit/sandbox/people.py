"""Made-up Indian users for the sandbox. Same people every run, none of them real.

Numbers have the right shape and check digit so they look and behave like the real
thing, but they are random. Emails use example.com, which can never be delivered to.
"""

from __future__ import annotations

import random
import string
import uuid
from dataclasses import dataclass

from datatrail.common.elements import Element
from datatrail.detectors.checksums import gstin_check_char, luhn_check_digit, verhoeff_check_digit

_FIRST = [
    "Ananya",
    "Rohan",
    "Priya",
    "Arjun",
    "Kavya",
    "Vikram",
    "Meera",
    "Aditya",
    "Sneha",
    "Karthik",
    "Divya",
    "Rahul",
    "Nisha",
    "Siddharth",
    "Pooja",
    "Imran",
    "Fatima",
    "Joseph",
    "Harpreet",
    "Lakshmi",
    "Manoj",
    "Tenzin",
    "Zoya",
    "Gaurav",
    "Ishita",
]
_LAST = [
    "Sharma",
    "Iyer",
    "Nair",
    "Reddy",
    "Das",
    "Singh",
    "Menon",
    "Joshi",
    "Patel",
    "Rao",
    "Khan",
    "Fernandes",
    "Bose",
    "Kulkarni",
    "Thomas",
    "Gill",
    "Pillai",
    "Verma",
    "Dorjee",
    "Shaikh",
    "Banerjee",
    "Hegde",
    "Chauhan",
    "Mishra",
    "Naidu",
]
_PLACES = [
    ("Indiranagar, Bengaluru", "560038"), ("Andheri West, Mumbai", "400058"),
    ("Salt Lake, Kolkata", "700091"), ("T. Nagar, Chennai", "600017"),
    ("Banjara Hills, Hyderabad", "500034"), ("Kothrud, Pune", "411038"),
    ("Hazratganj, Lucknow", "226001"), ("Fort Kochi, Kochi", "682001"),
]  # fmt: skip
_BANKS = ("HDFC", "ICIC", "SBIN", "UTIB", "KKBK")


@dataclass(frozen=True)
class Person:
    id: str
    name: str
    dob: str
    values: dict[Element, str]

    def value(self, element: Element) -> str:
        return self.values[element]


class People:
    def __init__(self, n: int, seed: int = 2023):
        self.rng = random.Random(seed)
        self.people = [self._person(i) for i in range(n)]

    def __getitem__(self, i: int) -> Person:
        return self.people[i % len(self.people)]

    def uuid(self, label: str, i: int) -> str:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"datatrail:{label}:{i}"))

    def _digits(self, n: int) -> str:
        return "".join(self.rng.choice(string.digits) for _ in range(n))

    def _person(self, i: int) -> Person:
        rng = self.rng
        first, last = _FIRST[i % len(_FIRST)], _LAST[(i * 7 + 3) % len(_LAST)]
        dob = f"{rng.randint(1975, 2006)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
        mobile = rng.choice("6789") + self._digits(9)
        aadhaar = rng.choice("23456789") + self._digits(10)
        aadhaar += verhoeff_check_digit(aadhaar)
        letters = "".join(rng.choice(string.ascii_uppercase) for _ in range(3))
        pan = f"{letters}P{last[0]}{rng.randint(1000, 9999)}{rng.choice(string.ascii_uppercase)}"
        gstin = f"29{pan}1Z"
        card = "4" + self._digits(14)
        area, pin = rng.choice(_PLACES)
        return Person(
            self.uuid("user", i),
            f"{first} {last}",
            dob,
            {
                Element.NAME: f"{first} {last}",
                Element.DOB: dob,
                Element.MOBILE: f"+91 {mobile[:5]} {mobile[5:]}",
                Element.EMAIL: f"{first}.{last}@example.com".lower(),
                Element.AADHAAR: f"{aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}",
                Element.PAN: pan,
                Element.GSTIN: gstin + gstin_check_char(gstin),
                Element.CARD: card + luhn_check_digit(card),
                Element.BANK_ACCOUNT: rng.choice("123456789") + self._digits(13),
                Element.IFSC: f"{rng.choice(_BANKS)}0{self._digits(6)}",
                Element.UPI: f"{first.lower()}{self._digits(2)}@okhdfcbank",
                Element.ADDRESS: f"{rng.randint(1, 240)}, {area}",
                Element.PIN_CODE: pin,
                Element.IP_ADDRESS: f"203.0.113.{i + 1}",  # reserved for documentation
                Element.DEVICE_ID: "".join(rng.choice("0123456789abcdef") for _ in range(16)),
            },
        )

    def users(self) -> list[dict]:
        return [
            {
                "id": p.id,
                "email": p.values[Element.EMAIL],
                "phone": p.values[Element.MOBILE],
                "meta": {"full_name": p.name},
            }
            for p in self.people
        ]
