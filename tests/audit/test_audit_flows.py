"""Personal data must be followed across files, and harmless code must stay quiet."""

import textwrap

import pytest

pytest.importorskip("tree_sitter", reason="needs the code extra")

from datatrail.audit.hints import elements_for  # noqa: E402
from datatrail.audit.jsflow import analyse  # noqa: E402


def flows(tmp_path, files: dict[str, str], schema=None) -> set[tuple[str, str]]:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    report = analyse(tmp_path, schema)
    assert report.errors == {}
    return {(f.taint.element.value, f.sink.target) for f in report.flows}


LIB = 'import { createClient } from "@supabase/supabase-js";\nexport const supabase = createClient("u", "k");\n'  # noqa: E501


def test_form_to_table_through_two_files(tmp_path):
    got = flows(tmp_path, {
        "src/lib/db.ts": LIB,
        "src/lib/save.ts": """
            import { supabase } from "@/lib/db";
            export const save = async (row) => { await supabase.from("people").insert(row); };
        """,
        "src/Form.tsx": """
            import { useState } from "react";
            import { save } from "@/lib/save";
            export default function Form() {
              const [aadhaarNo, setAadhaarNo] = useState("");
              return <button onClick={() => save({ id: aadhaarNo })}>Go</button>;
            }
        """,
    })  # fmt: skip
    assert got == {("AADHAAR", "people")}


def test_props_callbacks_and_react_state(tmp_path):
    got = flows(tmp_path, {
        "Page.jsx": """
            import { Child } from "./Child";
            export function Page() {
              const [data, setData] = useState({ phone: "" });
              const send = (value) => console.log("saving", value);
              return <Child onSave={send} data={data} />;
            }
        """,
        "Child.jsx": """
            export function Child({ onSave, data }) {
              return <button onClick={() => onSave(data.phone)}>Save</button>;
            }
        """,
    })  # fmt: skip
    assert got == {("MOBILE", "Browser console")}


def test_select_star_uses_the_real_columns(tmp_path):
    files = {"a.ts": LIB + """
        async function load() {
          const { data } = await supabase.from("patients").select("*");
          console.log(data);
        }
    """}  # fmt: skip
    schema = {"patients": ["id", "full_name", "aadhaar", "ward"]}
    assert flows(tmp_path, files, schema) == {
        ("AADHAAR", "Browser console"), ("NAME", "Browser console"),
    }  # fmt: skip


def test_select_of_harmless_columns_is_quiet(tmp_path):
    files = {"a.ts": LIB + """
        const { data } = await supabase.from("patients").select("id, ward");
        console.log(data);
    """}  # fmt: skip
    assert flows(tmp_path, files, {"patients": ["id", "full_name", "ward"]}) == set()


def test_next_api_route_is_joined_to_the_fetch_that_calls_it(tmp_path):
    got = flows(tmp_path, {
        "app/signup/page.tsx": """
            export default function P() {
              const onSubmit = async (e) => {
                const form = new FormData(e.target);
                await fetch("/api/signup", { method: "POST",
                  body: JSON.stringify({ mail: form.get("email") }) });
              };
              return <form onSubmit={onSubmit} />;
            }
        """,
        "app/api/signup/route.ts": """
            import { Resend } from "resend";
            const resend = new Resend(process.env.KEY);
            export async function POST(req) {
              const body = await req.json();
              await resend.emails.send({ to: body.mail, subject: "Hi" });
              console.log("sent");
            }
        """,
    })  # fmt: skip
    assert got == {("EMAIL", "Resend")}


def test_express_and_commonjs_still_work(tmp_path):
    got = flows(tmp_path, {
        "server.js": """
            const express = require("express");
            const app = express();
            app.post("/kyc", async (req, res) => {
              const { pan } = req.body;
              console.log("kyc", pan);
              res.json({ ok: true });
            });
        """,
    })  # fmt: skip
    assert got == {("PAN", "Server logs")}


def test_tagging_a_response_does_not_carry_the_request(tmp_path):
    got = flows(tmp_path, {"a.ts": """
        async function go(phone) {
          const res = await fetch("https://api.example.com/x", { body: JSON.stringify({ phone }) });
          const json = await res.json();
          console.log(json, res.status);
        }
    """})  # fmt: skip
    assert got == {("MOBILE", "api.example.com")}


def test_a_record_id_is_not_the_record(tmp_path):
    code = """
        import { getDocs, collection } from "firebase/firestore";
        const snap = await getDocs(collection(db, "patients"));
        snap.forEach((doc) => { console.log(doc.id); });
        const show = (customer) => console.log(customer.id, customer.phone);
    """
    assert flows(tmp_path, {"a.ts": code}) == {("MOBILE", "Browser console")}


@pytest.mark.parametrize(
    "code",
    [
        'const [emailError, setE] = useState(""); console.log(emailError);',
        "const [showPan, setS] = useState(false); console.log(showPan);",
        "console.log(maskPhone(user.phone));",
        'console.log("phone", phone.length);',
        "const ok = isValidAadhaar(form.aadhaar); console.log(ok);",
        "console.log(product.name, category.name);",
        "console.log(process.env.WHATSAPP_TOKEN);",
        'console.error("login failed", error.message);',
        "const { PhoneIcon } = icons; console.log(PhoneIcon);",
        "console.log(`Loaded ${emails.length} emails`);",
    ],
)
def test_harmless_code_is_quiet(tmp_path, code):
    assert flows(tmp_path, {"a.tsx": code}) == set()


def test_recursion_and_cycles_end(tmp_path):
    got = flows(tmp_path, {
        "a.ts": 'import { b } from "./b"; export function a(x) { return b(x); }',
        "b.ts": 'import { a } from "./a"; export function b(x) { console.log(x); return a(x); }\n'
                'const [phone] = useState(""); b(phone);',
    })  # fmt: skip
    assert got == {("MOBILE", "Browser console")}


@pytest.mark.parametrize(
    ("name", "context", "expected"),
    [
        ("aadhaarNumber", "", ["AADHAAR"]),
        ("ifsc_code", "", ["IFSC"]),
        ("name", "customers", ["NAME"]),
        ("name", "products", []),
        ("phone_verified", "", []),
        ("company", "", []),
        ("email_template", "", []),
        ("panel", "", []),
        # a shop or a hospital is not a person, but the people linked to it are
        ("address", "stores", []),
        ("hospital_address", "doctors", []),
        ("phone", "shop_orders", ["MOBILE"]),
        ("owner_phone", "stores", ["MOBILE"]),
        ("phone", "hospital_patients", ["MOBILE"]),
        ("display_name", "roles", []),
        ("display_name", "profiles", ["NAME"]),
        ("gst_rate", "products", []),
        ("aadhaar_iv", "kyc", []),
        ("ip_address", "audit_logs", ["IP_ADDRESS"]),
        ("name", "customer_segments", []),
        ("support_email", "settings", []),
    ],
)
def test_names_in_context(name, context, expected):
    assert [e.value for e in elements_for(name, context)] == expected
