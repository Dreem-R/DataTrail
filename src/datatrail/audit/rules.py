"""The DPDP duty behind each kind of finding.

IDs follow the rule pack planned in ROADMAP.md section 4. Citations are to the Digital
Personal Data Protection Act 2023 and the DPDP Rules 2025 (G.S.R. 846(E)); figures agree
with rules/params.yaml. Maximum penalties come from the Schedule to the Act. They are
ceilings set by the Data Protection Board case by case, not a prediction.
"""

from dataclasses import dataclass

IN_FORCE = "13 May 2027"  # main duties: Rule 1(4), 18 months after publication


@dataclass(frozen=True)
class Duty:
    title: str
    cite: str
    says: str  # the duty in plain words (ours, not the statutory text)
    penalty_crore: int


DUTIES: dict[str, Duty] = {
    "SEC-ACCESS": Duty(
        "Keep strangers out",
        "Act s.8(5); Rule 6(1)(b)",
        "Protect personal data with reasonable safeguards, including control over who can "
        "reach it.",
        250,
    ),
    "SEC-KEY": Duty(
        "Keep the master key private",
        "Act s.8(5); Rule 6(1)(b)",
        "Control access to the systems that hold personal data.",
        250,
    ),
    "SEC-LOG-PII": Duty(
        "Keep personal data out of logs",
        "Act s.8(5); Rule 6(1)(a)",
        "Protect personal data wherever it is, for example by masking it.",
        250,
    ),
    "SEC-HTTP-OUT": Duty(
        "Encrypt data on the move",
        "Act s.8(5); Rule 6(1)(a)",
        "Protect personal data with measures such as encryption.",
        250,
    ),
    "SEC-PLAINTEXT": Duty(
        "Do not store identity numbers in the clear",
        "Act s.8(5); Rule 6(1)(a)",
        "Encrypt, mask or replace high-risk values so that a leak reveals less.",
        250,
    ),
    "SHARE-THIRD-PARTY": Duty(
        "Tell people who gets their data, and have a contract",
        "Act s.5(1), s.6(1), s.8(2), s.11(1)(b)",
        "Use data only for the purpose in your notice, share it with processors only under a "
        "contract, and be able to list who received it.",
        50,
    ),
    "CHILD-TRACK": Duty(
        "Do not track children",
        "Act s.9(1), s.9(3); Rules 10 and 12",
        "For anyone under 18: get a parent's verifiable consent, and no tracking or targeted "
        "advertising unless an exemption applies.",
        200,
    ),
    "NOTICE-GAP": Duty(
        "Give a clear notice",
        "Act s.5(1); Rule 3",
        "Before or when asking for consent, say which data you collect and why.",
        50,
    ),
    "CONSENT-GAP": Duty(
        "Ask for consent properly",
        "Act s.6(1), s.6(4)",
        "Consent must be a clear yes to a specific purpose, and as easy to take back as to give.",
        50,
    ),
    "ERASE-GAP": Duty(
        "Let people delete their data",
        "Act s.8(7), s.12(3); Rule 14",
        "Erase personal data on request, or when consent is withdrawn, unless a law says to "
        "keep it.",
        50,
    ),
}
