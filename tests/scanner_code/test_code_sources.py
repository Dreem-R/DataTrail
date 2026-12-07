from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from datatrail.scanner.code.parser import parse_source  # noqa: E402
from datatrail.scanner.code.sources import find_request_fields, scan_paths  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "express_app"


def fields(code: str, language: str = "javascript", **kwargs) -> list[tuple]:
    parsed = parse_source(code, language, "app.js")
    return [(f.source, f.field) for f in find_request_fields(parsed, **kwargs)]


def test_member_access_on_body_and_query():
    code = "app.post('/u', (req, res) => { save(req.body.email); find(req.query.mobile); });"
    assert fields(code) == [("body", "email"), ("query", "mobile")]


def test_nested_path_and_trailing_method_call():
    code = "app.post('/u', (req, res) => { req.body.user.name; req.body.tags.map(t => t); });"
    assert fields(code) == [("body", "user.name"), ("body", "tags")]


def test_optional_chaining_and_string_subscript():
    code = "app.get('/u', (req, res) => { req.query?.pan; req.body['upi_id']; });"
    assert fields(code) == [("query", "pan"), ("body", "upi_id")]


def test_computed_subscript_reports_whole_object():
    code = "app.get('/u', (req, res) => { const k = 'x'; use(req.body[k]); });"
    assert fields(code) == [("body", None)]


def test_destructuring_with_rename_default_and_nesting():
    code = """
    app.post('/u', (req, res) => {
      const { email, phone: mobile, pin = '000000', address: { city } } = req.body;
    });
    """
    assert fields(code) == [
        ("body", "email"),
        ("body", "phone"),
        ("body", "pin"),
        ("body", "address.city"),
    ]


def test_rest_pattern_keeps_the_rest_of_the_object():
    code = "app.post('/u', (req, res) => { const { id, ...rest } = req.body; });"
    assert fields(code) == [("body", "id"), ("body", None)]


def test_destructured_request_in_body_and_in_parameters():
    code = """
    app.post('/a', (req, res) => { const { body: { aadhaar } } = req; });
    app.post('/b', ({ body: { pan }, query }, res) => {});
    """
    assert fields(code) == [("body", "aadhaar"), ("body", "pan"), ("query", None)]


def test_alias_of_body_is_followed():
    code = "app.put('/u', (req, res) => { const b = req.body; db.save(b.dob); });"
    assert fields(code) == [("body", "dob")]


def test_whole_body_passed_on():
    code = "app.post('/u', async (req, res) => { await prisma.user.create({ data: req.body }); });"
    assert fields(code) == [("body", None)]


def test_controller_detected_by_parameter_name():
    code = "export async function createUser(request, reply) { return request.body.email; }"
    assert fields(code, "typescript") == [("body", "email")]


def test_route_handler_with_any_request_name():
    code = "router.post('/u', (r, s) => { r.body.mobile; });"
    assert fields(code) == [("body", "mobile")]


def test_error_middleware_uses_second_parameter():
    code = "app.use((err, req, res, next) => { log(req.body.card_no); });"
    assert fields(code) == [("body", "card_no")]


def test_non_handlers_and_other_objects_are_ignored():
    code = """
    const total = (order) => order.body.total;
    app.post('/u', (req, res) => { res.body.email; other.body.email; req.files.avatar; });
    """
    assert fields(code) == []


def test_shadowed_request_name_in_nested_function_is_ignored():
    code = "app.post('/u', (req, res) => { rows.map((row, req) => req.body.x); req.body.email; });"
    assert fields(code) == [("body", "email")]


def test_params_are_tracked_by_default():
    code = "app.get('/u/:id', (req, res) => { req.params.id; req.body.email; });"
    assert fields(code) == [("params", "id"), ("body", "email")]
    assert fields(code, sources={"params"}) == [("params", "id")]


def test_destructured_params():
    code = "router.delete('/users/:userId', (req, res) => { const { userId } = req.params; });"
    assert fields(code) == [("params", "userId")]


def test_other_sources_only_when_asked():
    code = "app.get('/u', (req, res) => { req.headers.authorization; req.cookies.sid; });"
    assert fields(code) == []
    assert fields(code, sources={"headers", "cookies"}) == [
        ("headers", "authorization"),
        ("cookies", "sid"),
    ]


def test_unknown_source_is_rejected():
    with pytest.raises(ValueError):
        fields("", sources={"bodyy"})


def test_route_labels_and_positions():
    parsed = parse_source(
        "router.route('/users/:id')\n  .put((req, res) => req.body.dob);", "javascript", "r.js"
    )
    (f,) = find_request_fields(parsed)
    assert (f.file, f.line, f.column, f.route) == ("r.js", 2, 22, "PUT /users/:id")
    assert f.symbol == "req.body.dob"
    assert f.leaf == "dob"


def test_scan_paths_over_fixture_app():
    report = scan_paths(FIXTURE)
    assert report.files_scanned == 2
    assert report.errors == {}
    got = {(f.file, f.source, f.field, f.route) for f in report.fields}
    users = "src/routes/users.ts"
    payments = "src/controllers/payments.js"
    assert got == {
        (payments, "body", None, None),
        (payments, "body", "payer.upi_id", None),
        (payments, "body", "items", None),
        (users, "body", "name", "POST /users"),
        (users, "body", "email", "POST /users"),
        (users, "body", "phone", "POST /users"),
        (users, "body", "address", "POST /users"),
        (users, "query", "pan", "GET /users/search"),
        (users, "query", "city", "GET /users/search"),
        (users, "body", "dob", "PUT /users/:id"),
        (users, "params", "id", "PUT /users/:id"),
        (users, "body", "aadhaar", "PATCH /users/:id/kyc"),
        (users, "body", "pan_no", "PATCH /users/:id/kyc"),
    }
