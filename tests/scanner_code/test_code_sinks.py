import pytest

pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from datatrail.scanner.code.parser import parse_source  # noqa: E402
from datatrail.scanner.code.sinks import find_sinks, host_of  # noqa: E402


def sinks(code: str, language: str = "javascript") -> list[tuple]:
    parsed = parse_source(code, language, "app.js")
    return [(s.sink_type.value, s.symbol, s.model, s.host) for s in find_sinks(parsed)]


def test_prisma_writes_with_model_names():
    code = """
    async function save(data) {
      await prisma.user.create({ data });
      await prisma.order.createMany({ data: [] });
      await prisma.user.update({ where: { id: 1 }, data });
      await prisma.profile.upsert({ where: {}, create: data, update: data });
      await prisma.user.findMany();      // a read, not a sink
      await prisma.$transaction([]);     // not a model
    }"""
    assert sinks(code) == [
        ("orm_write", "prisma.user.create", "user", None),
        ("orm_write", "prisma.order.createMany", "order", None),
        ("orm_write", "prisma.user.update", "user", None),
        ("orm_write", "prisma.profile.upsert", "profile", None),
    ]


def test_prisma_client_names():
    code = """
    const client = new PrismaClient();
    class Repo { save(d) { return this.prisma.user.create({ data: d }); } }
    client.account.create({ data: {} });
    db.session.update({ data: {} });
    tx.payment.create({ data: {} });
    store.user.create({ data: {} });   // unknown receiver: not Prisma
    """
    assert [s[1] for s in sinks(code)] == [
        "this.prisma.user.create",
        "client.account.create",
        "db.session.update",
        "tx.payment.create",
    ]


def test_loggers():
    code = """
    const audit = winston.createLogger({});
    const log = pino();
    console.log(a); console.error(a); console.table(a);
    logger.info(a); log.warn(a); req.log.error(a); this.logger.debug(a);
    audit.info(a); appLogger.fatal(a);
    Math.log(2); logger.child({});
    """
    assert [(s[0], s[1]) for s in sinks(code)] == [
        ("logger", "console.log"),
        ("logger", "console.error"),
        ("logger", "logger.info"),
        ("logger", "log.warn"),
        ("logger", "req.log.error"),
        ("logger", "this.logger.debug"),
        ("logger", "audit.info"),
        ("logger", "appLogger.fatal"),
    ]


def test_outbound_http_with_literal_hosts():
    code = """
    const kyc = axios.create({ baseURL: "https://kyc.example.in/v2" });
    fetch("https://psp.example.in/pay");
    fetch(`https://sms.example.in/send/${id}`);
    fetch(`https://${region}.example.in/x`);
    fetch(url);
    axios({ url: "https://crm.example.in/leads", method: "post" });
    axios.post("//cdn.example.in/upload", body);
    axios.get(`${base}/users`);
    kyc.post("/verify", { pan });
    other.post("/x");                 // not an axios instance
    """
    assert sinks(code) == [
        ("http_out", "fetch", None, "psp.example.in"),
        ("http_out", "fetch", None, "sms.example.in"),
        ("http_out", "fetch", None, None),
        ("http_out", "fetch", None, None),
        ("http_out", "axios", None, "crm.example.in"),
        ("http_out", "axios.post", None, "cdn.example.in"),
        ("http_out", "axios.get", None, None),
        ("http_out", "kyc.post", None, "kyc.example.in"),
    ]


def test_typescript_and_positions():
    code = (
        "export const h = async (req: Request) => {\n"
        "  await prisma.user\n"
        "    .create({ data: req.body as User });\n"
        "};"
    )
    (sink,) = find_sinks(parse_source(code, "typescript", "src/h.ts"), "src/h.ts")
    assert (sink.file, sink.line, sink.column) == ("src/h.ts", 2, 9)
    assert sink.symbol == "prisma.user.create"  # whitespace in the chain is dropped


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://api.example.in/v1?x=1", "api.example.in"),
        ("http://localhost:8080/health", "localhost"),
        ("//cdn.example.in", "cdn.example.in"),
        ("/relative/path", None),
        ("https://${region}.example.in", None),
        ("https://", None),
        (None, None),
    ],
)
def test_host_of(url, host):
    assert host_of(url) == host
