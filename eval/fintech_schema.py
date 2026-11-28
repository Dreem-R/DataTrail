"""The demo fintech app's tables, with the true label of every column.

This is the single source of truth. `seed.py` builds the Postgres DDL from it,
and `ground_truth.json` (the answer key every benchmark scores against) is
generated from it with `python eval/seed.py --write-ground-truth`. A test
checks that the committed JSON still matches this file.

Column names are deliberately messy, the way real Indian codebases are:
Hinglish (`pita_ka_naam`, `janm_tithi`, `pata`), abbreviations (`cust_ph`,
`mob_no`) and names that give no hint at all (`alt_contact`, `callback_no`).

Standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass, field

GROUND_TRUTH_VERSION = 1
DATABASE = "demo_fintech"
SCHEMA = "public"


@dataclass(frozen=True)
class Column:
    name: str
    sql_type: str
    # Element names (datatrail.common.elements.Element values) this column holds.
    # Empty means no personal data.
    elements: tuple[str, ...] = ()
    # For non-PII columns that are shaped like PII: which elements they imitate.
    look_alike_of: tuple[str, ...] = ()
    free_text: bool = False  # PII is embedded in prose, not the whole value
    notes: str = ""

    @property
    def kind(self) -> str:
        if self.free_text:
            return "free_text"
        if self.elements:
            return "pii"
        if self.look_alike_of:
            return "look_alike"
        return "none"


@dataclass(frozen=True)
class Table:
    name: str
    columns: tuple[Column, ...]
    constraints: tuple[str, ...] = field(default=())
    notes: str = ""


_ID = Column("id", "bigint primary key")
_TS = "timestamptz not null"

TABLES: tuple[Table, ...] = (
    Table(
        "users",
        (
            _ID,
            Column("cust_name", "text not null", ("NAME",)),
            Column("pita_ka_naam", "text", ("NAME",), notes="Father's name (Hinglish)."),
            Column("email_id", "text not null", ("EMAIL",)),
            Column(
                "mob_no",
                "text not null",
                ("MOBILE",),
                notes="Mixed formats: bare, +91, '+91 ', 0 and 91 prefixes.",
            ),
            Column(
                "alt_contact",
                "text",
                ("MOBILE",),
                notes="No name hint at all; only the values say it is a mobile number.",
            ),
            Column("janm_tithi", "date not null", ("DOB",), notes="Date of birth (Hinglish)."),
            Column("pata", "text not null", ("ADDRESS",), notes="Address (Hinglish)."),
            Column(
                "pin",
                "text not null",
                ("PIN_CODE",),
                notes="'pin' alone is ambiguous (could be a login PIN).",
            ),
            Column(
                "signup_ip",
                "inet",
                ("IP_ADDRESS",),
                notes="IPv4 and IPv6. Postgres inet type: inet::text appends a netmask "
                "('1.2.3.4/32'), host() gives the bare address.",
            ),
            Column("device_id", "text", ("DEVICE_ID",), notes="Android ID or iOS IDFV."),
            Column(
                "customer_no",
                "text not null unique",
                look_alike_of=("MOBILE",),
                notes="10-digit customer number starting 6-9.",
            ),
            Column(
                "app_ver",
                "text",
                look_alike_of=("IP_ADDRESS",),
                notes="Four-part version string such as 4.12.1.3.",
            ),
            Column(
                "created_at",
                _TS,
                look_alike_of=("DOB",),
                notes="Signup time, not a birth date.",
            ),
        ),
    ),
    Table(
        "kyc_docs",
        (
            _ID,
            Column("user_id", "bigint not null references users(id)"),
            Column(
                "aadhaar_no",
                "text not null",
                ("AADHAAR",),
                notes="Valid Verhoeff check digit; about 40% written with spaces.",
            ),
            Column("pan_no", "text not null", ("PAN",), notes="Individual PANs (4th letter P)."),
            Column(
                "gstin",
                "text",
                ("GSTIN",),
                notes="Only for business users (about 20%), NULL otherwise.",
            ),
            Column("doc_type", "text not null", notes="Which document was uploaded."),
            Column("kyc_status", "text not null"),
            Column("verified_at", "timestamptz"),
        ),
    ),
    Table(
        "orders",
        (
            _ID,
            Column("user_id", "bigint not null references users(id)"),
            Column(
                "order_id",
                "text not null unique",
                look_alike_of=("AADHAAR",),
                notes="12 digits starting 2-9. About 1 in 10 pass Verhoeff by chance.",
            ),
            Column(
                "invoice_no",
                "text not null",
                look_alike_of=("AADHAAR",),
                notes="YYYYMMDD + 4-digit sequence: 12 digits starting with 2.",
            ),
            Column(
                "sku",
                "text not null",
                look_alike_of=("PAN",),
                notes="Product code that matches the PAN pattern, e.g. MOBPS1234B.",
            ),
            Column("qty", "integer not null"),
            Column("amount", "numeric(12,2) not null"),
            Column("ship_to_naam", "text not null", ("NAME",)),
            Column("ship_pata", "text not null", ("ADDRESS",)),
            Column(
                "ship_pin",
                "text not null",
                ("PIN_CODE",),
                notes="No dictionary phrase covers 'ship_pin'.",
            ),
            Column("cust_ph", "text not null", ("MOBILE",)),
            Column("ordered_at", _TS),
            Column(
                "delivery_date",
                "date",
                look_alike_of=("DOB",),
                notes="A plain date that is not a birth date.",
            ),
        ),
    ),
    Table(
        "payments",
        (
            _ID,
            Column("order_ref", "bigint not null references orders(id)"),
            Column("method", "text not null", notes="upi, card or netbanking."),
            Column(
                "upi_handle",
                "text",
                ("UPI",),
                notes="Set only when method = upi.",
            ),
            Column(
                "card_no",
                "text",
                ("CARD",),
                notes="Full card number stored in plain text (the SEC-PLAINTEXT case). "
                "Set only when method = card.",
            ),
            Column(
                "acc_no",
                "text",
                ("BANK_ACCOUNT",),
                notes="Set for netbanking and refunds. ICICI-style 12-digit numbers can "
                "pass Verhoeff.",
            ),
            Column("ifsc_code", "text", ("IFSC",), notes="Set together with acc_no."),
            Column(
                "utr_no",
                "text not null",
                look_alike_of=("AADHAAR",),
                notes="12-digit bank reference number (UTR/RRN).",
            ),
            Column("amount", "numeric(12,2) not null"),
            Column("status", "text not null"),
            Column("paid_at", _TS),
        ),
    ),
    Table(
        "support_tickets",
        (
            _ID,
            Column("user_id", "bigint not null references users(id)"),
            Column(
                "ticket_no",
                "text not null unique",
                look_alike_of=("MOBILE",),
                notes="10-digit ticket number starting 6-9.",
            ),
            Column("subject", "text not null"),
            Column(
                "body",
                "text not null",
                ("MOBILE", "EMAIL", "AADHAAR", "ADDRESS"),
                free_text=True,
                notes="Customer message in English or Hinglish. Some rows quote a mobile, "
                "email, Aadhaar or address; others quote only order IDs or UTRs.",
            ),
            Column("contact_email", "text", ("EMAIL",)),
            Column("callback_no", "text", ("MOBILE",), notes="No dictionary phrase matches."),
            Column(
                "reply_from",
                "text not null",
                look_alike_of=("EMAIL",),
                notes="System sender such as noreply@ or support@, not a person.",
            ),
            Column("agent_naam", "text not null", ("NAME",), notes="Support agent (employee)."),
            Column("status", "text not null"),
            Column("opened_at", _TS),
        ),
    ),
)


def ddl() -> list[str]:
    """CREATE TABLE statements, in dependency order."""
    statements = []
    for t in TABLES:
        cols = ",\n  ".join(f"{c.name} {c.sql_type}" for c in t.columns)
        statements.append(f"CREATE TABLE {t.name} (\n  {cols}\n)")
    return statements


def ground_truth() -> dict:
    """The answer key as a JSON-ready dict."""
    columns = []
    for t in TABLES:
        for c in t.columns:
            entry = {
                "table": t.name,
                "column": c.name,
                "kind": c.kind,
                "elements": list(c.elements),
            }
            if c.look_alike_of:
                entry["look_alike_of"] = list(c.look_alike_of)
            if c.notes:
                entry["notes"] = c.notes
            columns.append(entry)
    return {
        "version": GROUND_TRUTH_VERSION,
        "dataset": DATABASE,
        "schema": SCHEMA,
        "generated_by": "eval/seed.py --write-ground-truth (from eval/fintech_schema.py)",
        "labels": {
            "pii": "Column holds this personal-data element in every non-NULL row.",
            "free_text": "Prose column; some rows embed the listed elements.",
            "look_alike": "No personal data, but shaped like the listed elements. "
            "Flagging it is a false positive.",
            "none": "No personal data.",
        },
        "columns": columns,
    }
