"""The sandbox must be right about who can read what, including the awkward cases."""

import pytest

from datatrail.audit import sandbox
from datatrail.audit.engine import Audit
from datatrail.audit.fixes import lets_everyone_in

needs_sandbox = pytest.mark.skipif(
    sandbox.available() is not None, reason=f"sandbox: {sandbox.available()}"
)

PEOPLE = """
create table public.customers (
  id uuid primary key references auth.users(id),
  full_name text not null, phone text not null
);
alter table public.customers enable row level security;
create policy "own" on public.customers for select using (auth.uid() = id);
"""


def run(tmp_path, *migrations):
    folder = tmp_path / "supabase" / "migrations"
    folder.mkdir(parents=True)
    for n, sql in enumerate(migrations):
        (folder / f"{n:03d}_m.sql").write_text(sql, encoding="utf-8")
    job = Audit(tmp_path)
    report = job.run()
    return job, {s["name"]: s["status"] for s in report["stores"]}, report


@needs_sandbox
@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("", "stranger"),  # row-level security never switched on
        ("alter table t enable row level security;", "safe"),  # on, and no policy
        ("alter table t enable row level security;"
         "create policy p on t for select using (true);", "stranger"),
        ("alter table t enable row level security;"
         "create policy p on t for select to authenticated using (true);", "member"),
        ("alter table t enable row level security;"
         "create policy p on t for select using (auth.uid() is not null);", "member"),
        ("alter table t enable row level security;"
         "create policy p on t for select using (auth.uid() = user_id);", "safe"),
        # a policy with no RLS does nothing: a classic mistake
        ("create policy p on t for select using (auth.uid() = user_id);", "stranger"),
        # two policies are OR-ed, so the generous one wins
        ("alter table t enable row level security;"
         "create policy a on t for select using (auth.uid() = user_id);"
         "create policy b on t for select using (true);", "stranger"),
        # ...but a restrictive one is AND-ed
        ("alter table t enable row level security;"
         "create policy a on t for select using (true);"
         "create policy b on t as restrictive for select using (auth.uid() = user_id);", "safe"),
        # no API access at all
        ("revoke all on t from anon, authenticated;", "safe"),
    ],
)  # fmt: skip
def test_access_matches_what_postgres_allows(tmp_path, sql, expected):
    table = (
        "create table t (id serial primary key, user_id uuid references auth.users(id), "
        "aadhaar_number text not null);"
    )
    _, status, _ = run(tmp_path, table + sql)
    assert status["t"] == expected


@needs_sandbox
def test_a_later_migration_can_fix_or_break_an_earlier_one(tmp_path):
    first = "create table t (id int primary key, user_id uuid, pan_number text);"
    _, status, _ = run(tmp_path, first, "alter table t enable row level security;")
    assert status["t"] == "safe"


@needs_sandbox
def test_view_leaks_a_locked_table_and_security_invoker_stops_it(tmp_path):
    leaky = "create view v as select full_name, phone from customers;"
    good = "create view w with (security_invoker = on) as select full_name, phone from customers;"
    _, status, _ = run(tmp_path, PEOPLE, leaky + good)
    assert status == {"customers": "safe", "v": "stranger", "w": "safe"}


@needs_sandbox
def test_rows_owned_through_a_parent_table_are_not_called_a_leak(tmp_path):
    orders = """
    create table orders (id uuid primary key default gen_random_uuid(),
                         customer_id uuid references customers(id));
    create table deliveries (id serial primary key, order_id uuid references orders(id),
                             address text, phone text);
    alter table orders enable row level security;
    alter table deliveries enable row level security;
    create policy o on orders for select using (customer_id = auth.uid());
    create policy d on deliveries for select using (
      exists (select 1 from orders where orders.id = order_id and customer_id = auth.uid()));
    """
    _, status, _ = run(tmp_path, PEOPLE, orders)
    assert status["deliveries"] == "safe"


@needs_sandbox
def test_admin_only_policy_is_safe(tmp_path):
    sql = """
    create type app_role as enum ('admin', 'user');
    create table user_roles (id uuid primary key default gen_random_uuid(), user_id uuid,
                             role app_role not null);
    alter table user_roles enable row level security;
    create function has_role(_u uuid, _r app_role) returns boolean
      language sql stable security definer set search_path = public as
      $$ select exists (select 1 from user_roles where user_id = _u and role = _r) $$;
    create table patients (id uuid primary key default gen_random_uuid(), full_name text,
                           phone text, aadhaar text);
    alter table patients enable row level security;
    create policy a on patients for all using (has_role(auth.uid(), 'admin'));
    """
    _, status, _ = run(tmp_path, sql)
    assert status["patients"] == "safe"


@needs_sandbox
def test_security_definer_function_is_caught(tmp_path):
    fn = """create function all_customers() returns setof customers
            language sql security definer as $$ select * from customers $$;"""
    _, _, report = run(tmp_path, PEOPLE, fn)
    assert any("all_customers()" in i["title"] for i in report["issues"])


@needs_sandbox
def test_fix_closes_every_hole_and_owners_keep_access(tmp_path):
    sql = """
    create table open_kyc (id serial primary key, user_id uuid references auth.users(id),
                           aadhaar_number text);
    create table loose (id serial primary key, user_id uuid, phone text);
    alter table loose enable row level security;
    create policy p on loose for all using (auth.role() = 'authenticated');
    create table orphan (id serial primary key, email text);
    create table notes (id serial primary key, kyc_id int references open_kyc(id), phone text);
    """
    job, status, _ = run(tmp_path, sql)
    assert status == {
        "open_kyc": "stranger", "loose": "member", "orphan": "stranger", "notes": "stranger",
    }  # fmt: skip
    proof = job.prove_fix()
    assert proof["errors"] == []
    assert {r["store"]: r["after"] for r in proof["results"]} == dict.fromkeys(status, 0)
    assert all(r["owner_ok"] for r in proof["results"] if r["store"] in ("open_kyc", "loose"))


@needs_sandbox
def test_new_supabase_defaults_are_tested_separately(tmp_path):
    granted = "create table a (id int primary key, email text); grant select on a to anon;"
    plain = "create table b (id int primary key, email text);"
    job, _, _ = run(tmp_path, granted + plain)
    assert job.stores["a"]["new_defaults"] is True
    assert job.stores["b"]["new_defaults"] is False


@needs_sandbox
def test_broken_statement_is_reported_not_hidden(tmp_path):
    _, status, report = run(
        tmp_path, "create table t (id int primary key, phone text); alter table nope add x int;"
    )
    assert status["t"] == "stranger"
    assert any("could not be replayed" in line for line in report["limits"])


@pytest.mark.parametrize(
    ("condition", "everyone"),
    [
        ("true", True),
        ("(auth.uid() IS NOT NULL)", True),
        ("(auth.role() = 'authenticated'::text)", True),
        ("(( SELECT auth.role() AS role) = 'authenticated'::text)", True),
        ("(auth.uid() = user_id)", False),
        ("has_role(auth.uid(), 'admin'::app_role)", False),
        ("is_public", False),
    ],
)
def test_lets_everyone_in(condition, everyone):
    assert lets_everyone_in(condition) is everyone


# --------------------------------------------- what real apps taught us


NOTES = """
create table notes (id uuid primary key, user_id uuid references auth.users(id), phone text);
alter table notes enable row level security;
"""


@needs_sandbox
@pytest.mark.parametrize(
    "gate",
    [
        # being in the table is what makes someone staff, so our test user must not be in it
        "create table admin_roles (user_id uuid primary key references auth.users(id));"
        "create function boss() returns boolean language sql security definer as"
        " $$ select exists (select 1 from admin_roles where user_id = auth.uid()) $$;",
        "create table employee_access (id int, user_id uuid references auth.users(id));"
        "create function boss() returns boolean language sql security definer as"
        " $$ select exists (select 1 from employee_access where user_id = auth.uid()) $$;",
        # the only roles on offer are powerful ones
        "create table team (user_id uuid primary key references auth.users(id),"
        " role text not null check (role in ('admin', 'faculty')));"
        "create function boss() returns boolean language sql security definer as"
        " $$ select exists (select 1 from team where user_id = auth.uid()) $$;",
        "create table profiles (id uuid primary key references auth.users(id),"
        " role text not null check (role in ('admin', 'faculty', 'student')));"
        "create function boss() returns boolean language sql security definer as"
        " $$ select role = 'faculty' from profiles where id = auth.uid() $$;",
    ],
)
def test_the_test_user_is_not_staff(tmp_path, gate):
    sql = gate + NOTES + "create policy p on notes for select using (boss());"
    _, status, _ = run(tmp_path, sql)
    assert status["notes"] == "safe"


@needs_sandbox
def test_customer_id_is_not_a_login_when_it_points_at_a_table(tmp_path):
    _, status, _ = run(tmp_path, """
        create table customers (id uuid primary key, user_id uuid references auth.users(id));
        create table addresses (id uuid primary key,
          customer_id uuid references customers(id), phone text, street text);
        alter table customers enable row level security;
        alter table addresses enable row level security;
        create policy c on customers for select using (user_id = auth.uid());
        create policy a on addresses for select using (exists (
          select 1 from customers c where c.id = customer_id and c.user_id = auth.uid()));
    """)  # fmt: skip
    assert status["addresses"] == "safe"


@needs_sandbox
def test_a_switch_that_is_off_by_default_opens_only_some_rows(tmp_path):
    job, _, report = run(tmp_path, """
        create table cards (id uuid primary key, user_id uuid references auth.users(id),
          phone text, sos_enabled boolean default false);
        alter table cards enable row level security;
        create policy own on cards for select using (user_id = auth.uid());
        create policy "sos page" on cards for select using (sos_enabled);
    """)  # fmt: skip
    assert 0 < job.stores["cards"]["stranger_rows"] < 25
    assert "“sos page” lets them in when `sos_enabled`" in report["issues"][0]["text"]


@needs_sandbox
def test_a_security_statement_that_failed_means_unclear(tmp_path):
    """Never call a table open or safe when the statement that decides it did not run."""
    _, status, report = run(tmp_path, """
        create table a (id uuid primary key, phone text);
        alter table a enable row level security;
        create policy p on a for select using (missing_function());
        create table b (id uuid primary key, phone text);
        revoke select on b from anon, missing_role;
        create table c (id uuid primary key, phone text);
    """)  # fmt: skip
    assert status == {"a": "unsure", "b": "unsure", "c": "stranger"}
    assert any("`a` looked safe" in x for x in report["limits"])
    assert any("`b` looked open" in x for x in report["limits"])


@needs_sandbox
def test_a_policy_dropped_later_is_not_brought_back_by_the_retry(tmp_path):
    _, status, _ = run(
        tmp_path,
        'create policy "all" on public.notes for select using (true);',  # no table yet: fails
        NOTES + 'drop policy if exists "all" on notes;',
    )
    assert status["notes"] == "safe"


@needs_sandbox
def test_a_table_nobody_may_read_does_not_stop_the_audit(tmp_path):
    _, status, _ = run(tmp_path, """
        create table a (id uuid primary key, phone text);
        create function boom() returns boolean language plpgsql as
          $$ begin raise exception 'no'; end $$;
        alter table a enable row level security;
        create policy p on a for select using (boom());
    """)  # fmt: skip
    assert status["a"] == "safe"
