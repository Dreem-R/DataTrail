from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from datatrail.scanner.code.flows import analyse_file  # noqa: E402
from datatrail.scanner.code.parser import parse_source  # noqa: E402
from datatrail.scanner.code.sources import scan_paths  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "express_app"


def flows(code: str) -> list[tuple]:
    facts = analyse_file(parse_source(code, "javascript", "app.js"))
    return [(f.field.field, f.sink.symbol, f.via) for f in facts.flows]


def test_read_inside_the_call_reaches_the_sink():
    code = "app.post('/u', (req, res) => { logger.info(`new user ${req.body.email}`); });"
    assert flows(code) == [("email", "logger.info", None)]


def test_destructured_field_reaches_the_sink_through_its_local_name():
    code = """
    app.post('/u', async (req, res) => {
      const { email, phone: mobile, city } = req.body;
      await prisma.user.create({ data: { email, mobile } });
    });"""
    assert flows(code) == [
        ("email", "prisma.user.create", "email"),
        ("phone", "prisma.user.create", "mobile"),
    ]


def test_assigned_field_and_handler_parameter_pattern():
    code = """
    app.post('/a', (req, res) => { const pan = req.query.pan; axios.post(url, { pan }); });
    app.post('/b', ({ body: { aadhaar } }, res) => { console.log(aadhaar); });
    """
    assert flows(code) == [
        ("pan", "axios.post", "pan"),
        ("aadhaar", "console.log", "aadhaar"),
    ]


def test_alias_read_and_whole_object():
    code = """
    app.put('/u/:id', async (req, res) => {
      const body = req.body;
      await prisma.user.update({ where: { id: req.params.id }, data: { dob: body.dob } });
      await axios.post('https://psp.example.in/pay', req.body);
    });"""
    assert flows(code) == [
        ("id", "prisma.user.update", None),
        ("dob", "prisma.user.update", None),
        (None, "axios.post", None),
    ]


def test_bindings_do_not_leak_into_other_handlers():
    code = """
    app.post('/a', (req, res) => { const { email } = req.body; res.json({ ok: true }); });
    app.post('/b', (req, res) => { logger.info(email); });
    """
    assert flows(code) == []


def test_sinks_without_request_data_have_no_flow():
    code = (
        "app.get('/h', (req, res) => { console.log('health'); prisma.ping.create({ data: {} }); });"
    )
    facts = analyse_file(parse_source(code, "javascript", "app.js"))
    assert len(facts.sinks) == 2
    assert facts.flows == []


def test_fixture_app_flows():
    report = scan_paths(FIXTURE)
    assert {(s.file, s.line, s.sink_type.value) for s in report.sinks} == {
        ("src/controllers/payments.js", 5, "http_out"),
        ("src/controllers/payments.js", 7, "logger"),
        ("src/routes/users.ts", 10, "orm_write"),
        ("src/routes/users.ts", 11, "logger"),
        ("src/routes/users.ts", 23, "orm_write"),
    }
    got = {(f.field.field, f.sink.symbol, f.via) for f in report.flows}
    assert ("phone", "prisma.user.create", "mobile") in got
    assert ("email", "logger.info", None) in got
    assert ("dob", "prisma.user.update", None) in got
    assert (None, "axios.post", None) in got
    assert len(got) == 8
