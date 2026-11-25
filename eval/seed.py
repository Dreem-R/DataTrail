"""Build the synthetic "demo fintech app" database in PostgreSQL.

    python eval/seed.py                      # create/refill demo_fintech, print the report
    python eval/seed.py --dsn postgresql://postgres@localhost:5432/demo_fintech
    python eval/seed.py --users 5000 --seed 7
    python eval/seed.py --write-ground-truth # regenerate eval/ground_truth.json only

The connection string comes from --dsn, then $DATABASE_URL, then
postgresql://postgres@localhost:5432/demo_fintech. Put the password in
$PGPASSWORD or a pgpass file, not on the command line. The database is created
if it does not exist.

Each run drops and recreates the five demo tables (users, kyc_docs, orders,
payments, support_tickets) and nothing else. The same --seed always gives the
same rows.

Needs `pip install -e ".[eval]"` (Faker and psycopg). Synthetic data only.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
from collections.abc import Iterator
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import fintech_schema as fs
import synth_ids as ids

EVAL_DIR = Path(__file__).resolve().parent
GROUND_TRUTH_PATH = EVAL_DIR / "ground_truth.json"
OUT_DIR = EVAL_DIR / "out"
DEFAULT_DSN = f"postgresql://postgres@localhost:5432/{fs.DATABASE}"

IST = timezone(timedelta(hours=5, minutes=30))
# Fixed "now" so a given seed always produces identical rows.
EPOCH = datetime(2026, 11, 1, 12, 0, tzinfo=IST)

EMAIL_DOMAINS = ["gmail.com", "yahoo.co.in", "outlook.com", "rediffmail.com", "hotmail.com"]


# ---------------------------------------------------------------------------
# Row builders
# ---------------------------------------------------------------------------


class Builder:
    """Generates rows for every table from one seed."""

    def __init__(self, seed: int, n_users: int, n_orders: int, n_tickets: int):
        from faker import Faker

        self.rng = random.Random(seed)
        self.fake = Faker("en_IN")
        self.fake.seed_instance(seed)
        self.n_users, self.n_orders, self.n_tickets = n_users, n_orders, n_tickets
        self.users: list[dict] = []
        self.orders: list[dict] = []
        self.agents = [f"{self.fake.first_name()} {self.fake.last_name()}" for _ in range(8)]

    # -- helpers ------------------------------------------------------------

    def _when(self, days_back: int = 365) -> datetime:
        return EPOCH - timedelta(seconds=self.rng.randint(0, days_back * 86400))

    def _email(self, first: str, last: str) -> str:
        sep = self.rng.choice([".", "_", ""])
        n = self.rng.choice(["", str(self.rng.randint(1, 99)), str(self.rng.randint(1970, 2005))])
        # Faker surnames include things like "D’Alia"; keep the local part ASCII.
        clean = [re.sub(r"[^a-z0-9]", "", s.lower()) for s in (first, last)]
        return f"{clean[0]}{sep}{clean[1]}{n}@{self.rng.choice(EMAIL_DOMAINS)}"

    def _address(self, pin: str | None = None) -> str:
        """Faker en_IN address with its postcode replaced by a valid PIN."""
        pin = pin or ids.pin_code(self.rng)
        return re.sub(r"\d{6}$", pin, self.fake.address().replace("\n", ", "))

    # -- tables -------------------------------------------------------------

    def users_rows(self) -> Iterator[dict]:
        rng, fake = self.rng, self.fake
        seen_customer_nos: set[str] = set()
        for uid in range(1, self.n_users + 1):
            first, last = fake.first_name(), fake.last_name()
            father = f"{fake.first_name_male()} {last}"
            mob = ids.mobile(rng)
            cno = ids.customer_no(rng)
            while cno in seen_customer_nos:
                cno = ids.customer_no(rng)
            seen_customer_nos.add(cno)
            created = self._when(720)
            pin = ids.pin_code(rng)
            row = {
                "id": uid,
                "cust_name": f"{first} {last}",
                "pita_ka_naam": father if rng.random() < 0.85 else None,
                "email_id": self._email(first, last),
                "mob_no": mob,
                "alt_contact": ids.mobile(rng, "plain") if rng.random() < 0.35 else None,
                "janm_tithi": fake.date_between(date(1955, 1, 1), date(2007, 12, 31)),
                "pata": self._address(pin),
                "pin": pin,
                "signup_ip": fake.ipv4_public() if rng.random() < 0.85 else fake.ipv6(),
                "device_id": ids.device_id(rng) if rng.random() < 0.9 else None,
                "customer_no": cno,
                "app_ver": ids.app_version(rng),
                "created_at": created,
            }
            self.users.append({"id": uid, "first": first, "last": last, "mob": mob,
                               "email": row["email_id"], "created": created})  # fmt: skip
            yield row

    def kyc_rows(self) -> Iterator[dict]:
        rng = self.rng
        kid = 0
        for u in self.users:
            if rng.random() > 0.9:  # 10% never completed KYC
                continue
            kid += 1
            pan_no = ids.pan(rng, "P", u["last"])
            status = rng.choices(["verified", "pending", "rejected"], [80, 15, 5])[0]
            yield {
                "id": kid,
                "user_id": u["id"],
                "aadhaar_no": ids.aadhaar(rng),
                "pan_no": pan_no,
                "gstin": ids.gstin(rng, pan_no) if rng.random() < 0.2 else None,
                "doc_type": rng.choice(["aadhaar", "pan", "aadhaar+pan"]),
                "kyc_status": status,
                "verified_at": u["created"] + timedelta(hours=rng.randint(1, 72))
                if status == "verified"
                else None,
            }

    def orders_rows(self) -> Iterator[dict]:
        rng, fake = self.rng, self.fake
        seen: set[str] = set()
        for oid in range(1, self.n_orders + 1):
            u = rng.choice(self.users)
            when = self._when(365)
            order_no = ids.order_id(rng)
            while order_no in seen:
                order_no = ids.order_id(rng)
            seen.add(order_no)
            qty = rng.choices([1, 2, 3, 4], [70, 20, 7, 3])[0]
            amount = Decimal(rng.randint(99, 49999)) * qty + Decimal("0.00")
            gift = rng.random() < 0.15  # shipped to someone else
            ship_pin = ids.pin_code(rng)
            row = {
                "id": oid,
                "user_id": u["id"],
                "order_id": order_no,
                "invoice_no": ids.invoice_no(rng, when, oid),
                "sku": ids.sku(rng),
                "qty": qty,
                "amount": amount,
                "ship_to_naam": fake.name() if gift else f"{u['first']} {u['last']}",
                "ship_pata": self._address(ship_pin),
                "ship_pin": ship_pin,
                "cust_ph": u["mob"] if rng.random() < 0.8 else ids.mobile(rng),
                "ordered_at": when,
                "delivery_date": (when + timedelta(days=rng.randint(2, 9))).date()
                if rng.random() < 0.9
                else None,
            }
            self.orders.append({"id": oid, "order_id": order_no, "amount": amount,
                                "when": when, "user": u})  # fmt: skip
            yield row

    def payments_rows(self) -> Iterator[dict]:
        rng = self.rng
        pid = 0
        for o in self.orders:
            attempts = 2 if rng.random() < 0.08 else 1  # a failed try, then a retry
            for attempt in range(attempts):
                pid += 1
                method = rng.choices(["upi", "card", "netbanking"], [60, 25, 15])[0]
                bank = rng.choice(list(ids.BANKS))
                refund_acc = method != "netbanking" and rng.random() < 0.1
                paid = o["when"] + timedelta(minutes=rng.randint(0, 30) + attempt * 5)
                failed = attempt == 0 and attempts == 2
                yield {
                    "id": pid,
                    "order_ref": o["id"],
                    "method": method,
                    "upi_handle": ids.upi_id(rng, o["user"]["first"], o["user"]["mob"])
                    if method == "upi"
                    else None,
                    "card_no": ids.card_number(rng) if method == "card" else None,
                    "acc_no": ids.bank_account(rng, bank)
                    if method == "netbanking" or refund_acc
                    else None,
                    "ifsc_code": ids.ifsc(rng, bank)
                    if method == "netbanking" or refund_acc
                    else None,
                    "utr_no": ids.utr_no(rng, paid),
                    "amount": o["amount"],
                    "status": "failed"
                    if failed
                    else rng.choices(["success", "refunded"], [95, 5])[0],
                    "paid_at": paid,
                }

    def tickets_rows(self) -> Iterator[dict]:
        rng = self.rng
        seen: set[str] = set()
        for tid in range(1, self.n_tickets + 1):
            o = rng.choice(self.orders)
            u = o["user"]
            subject, body = self._ticket_text(o)
            tno = ids.ticket_no(rng)
            while tno in seen:
                tno = ids.ticket_no(rng)
            seen.add(tno)
            yield {
                "id": tid,
                "user_id": u["id"],
                "ticket_no": tno,
                "subject": subject,
                "body": body,
                "contact_email": u["email"] if rng.random() < 0.7 else None,
                "callback_no": ids.mobile(rng) if rng.random() < 0.5 else None,
                "reply_from": rng.choice(
                    [
                        "noreply@demofintech.example",
                        "support@demofintech.example",
                        "alerts@demofintech.example",
                    ]
                ),  # fmt: skip
                "agent_naam": rng.choice(self.agents),
                "status": rng.choices(["open", "in_progress", "resolved"], [20, 15, 65])[0],
                "opened_at": o["when"] + timedelta(hours=rng.randint(1, 240)),
            }

    def _ticket_text(self, o: dict) -> tuple[str, str]:
        rng, u = self.rng, o["user"]
        oid, amt = o["order_id"], o["amount"]
        templates = [
            # with personal data
            ("Callback request", f"Please call me back on {u['mob']}, payment of Rs {amt} "
             f"was deducted but order {oid} is not confirmed."),
            ("KYC failed", f"KYC rejected again. My aadhaar is {ids.aadhaar(rng)}, "
             "please check manually."),
            ("Statement needed", f"Send the account statement to {u['email']} please."),
            ("Address change", f"Address change karna hai. Naya pata: {self._address()}"),
            ("Refund status", f"Mera refund abhi tak nahi aaya. Order {oid}, "
             f"call karo {ids.mobile(rng)} pe."),
            # look-alikes only, no personal data
            ("Refund status", f"Refund not received for invoice "
             f"{ids.invoice_no(rng, o['when'], o['id'])}."),
            ("UPI stuck", f"UPI payment stuck, UTR {ids.utr_no(rng, o['when'])}. Amount Rs {amt}."),
            ("App crash", f"App crashes on login after update to {ids.app_version(rng)}."),
            ("Order delayed", f"Order {oid} abhi tak deliver nahi hua, please check."),
        ]  # fmt: skip
        return rng.choice(templates)


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------


def _dsn_for(dsn: str, dbname: str) -> str:
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    params = conninfo_to_dict(dsn)
    params["dbname"] = dbname
    return make_conninfo(**params)


def ensure_database(dsn: str) -> None:
    """Create the target database if it doesn't exist yet."""
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict

    dbname = conninfo_to_dict(dsn).get("dbname") or fs.DATABASE
    try:
        psycopg.connect(dsn).close()
        return
    except psycopg.OperationalError as e:
        if "does not exist" not in str(e):
            raise
    with psycopg.connect(_dsn_for(dsn, "postgres"), autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(dbname)))
    print(f"created database {dbname}")


def seed(dsn: str, seed_value: int, n_users: int, n_orders: int, n_tickets: int) -> dict:
    import psycopg
    from psycopg import sql

    b = Builder(seed_value, n_users, n_orders, n_tickets)
    producers = {
        "users": b.users_rows,
        "kyc_docs": b.kyc_rows,
        "orders": b.orders_rows,
        "payments": b.payments_rows,
        "support_tickets": b.tickets_rows,
    }
    counts = {}
    with psycopg.connect(dsn) as conn:
        names = [t.name for t in fs.TABLES]
        conn.execute(
            sql.SQL("DROP TABLE IF EXISTS {} CASCADE").format(
                sql.SQL(", ").join(map(sql.Identifier, reversed(names)))
            )
        )
        for stmt in fs.ddl():
            conn.execute(stmt)
        for table in fs.TABLES:
            cols = [c.name for c in table.columns]
            copy = sql.SQL("COPY {} ({}) FROM STDIN").format(
                sql.Identifier(table.name), sql.SQL(", ").join(map(sql.Identifier, cols))
            )
            n = 0
            with conn.cursor() as cur, cur.copy(copy) as cp:
                for row in producers[table.name]():
                    if row.keys() != set(cols):
                        raise RuntimeError(f"{table.name}: builder columns != schema columns")
                    cp.write_row([row[c] for c in cols])
                    n += 1
            counts[table.name] = n
            print(f"  {table.name:<16} {n:>6} rows")
        conn.execute(
            sql.SQL("COMMENT ON DATABASE {} IS {}").format(
                sql.Identifier(conn.info.dbname),
                sql.Literal("DataTrail synthetic demo data (eval/seed.py). Not real people."),
            )
        )
    return counts


# ---------------------------------------------------------------------------
# Ground truth
# ---------------------------------------------------------------------------


def write_ground_truth(path: Path = GROUND_TRUTH_PATH) -> None:
    path.write_text(json.dumps(fs.ground_truth(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path.relative_to(EVAL_DIR.parent)}")


def ground_truth_is_current(path: Path = GROUND_TRUTH_PATH) -> bool:
    try:
        return json.loads(path.read_text(encoding="utf-8")) == fs.ground_truth()
    except FileNotFoundError:
        return False


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument(
        "--dsn",
        default=os.environ.get("DATABASE_URL", DEFAULT_DSN),
        help="libpq connection string (default: $DATABASE_URL or %(default)s)",
    )
    p.add_argument("--seed", type=int, default=42, help="random seed (default: %(default)s)")
    p.add_argument("--users", type=int, default=1000)
    p.add_argument("--orders", type=int, default=3000)
    p.add_argument("--tickets", type=int, default=400)
    p.add_argument(
        "--sample",
        type=int,
        default=500,
        help="rows per column the report samples (default: %(default)s)",
    )
    p.add_argument(
        "--write-ground-truth",
        action="store_true",
        help="regenerate eval/ground_truth.json from fintech_schema.py and exit",
    )
    p.add_argument("--no-report", action="store_true")
    args = p.parse_args(argv)  # fmt: skip

    if args.write_ground_truth:
        write_ground_truth()
        return 0
    if not ground_truth_is_current():
        print("eval/ground_truth.json is out of date with fintech_schema.py; "
              "run: python eval/seed.py --write-ground-truth", file=sys.stderr)  # fmt: skip
        return 1
    if min(args.users, args.orders, args.tickets) < 1:
        p.error("--users, --orders and --tickets must be at least 1")

    import psycopg

    try:
        ensure_database(args.dsn)
    except psycopg.OperationalError as e:
        print(f"cannot connect to Postgres: {e}\n"
              "Pass --dsn or set DATABASE_URL, and put the password in PGPASSWORD "
              "or a pgpass file.", file=sys.stderr)  # fmt: skip
        return 1
    print(f"seeding (seed={args.seed})")
    counts = seed(args.dsn, args.seed, args.users, args.orders, args.tickets)

    if not args.no_report:
        import report

        report.run(args.dsn, sample=args.sample, row_counts=counts, seed_value=args.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
