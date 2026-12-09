# Scanning code for request fields and sinks

`datatrail scan-code` parses an Express app's JavaScript and TypeScript with tree-sitter and reports three things (FR-07):

- **Sources:** every place a handler reads data sent by the client (`req.body.*`, `req.query.*` and `req.params.*` by default).
- **Sinks:** every call where data leaves the app: a Prisma write, a logger call or an outbound HTTP call.
- **Flows:** which request fields reach which sinks inside the same handler.

Only file paths, line numbers, route labels, field names and literal hosts come out. The scanner never runs the code and never sees values.

## Install and run

```powershell
pip install -e ".[dev,code]"
datatrail scan-code path\to\express-app
```

```
src/routes/users.ts
     9:17  POST /users                  { email } = req.body                     EMAIL
     9:24  POST /users                  { phone } = req.body                     MOBILE
    16:15  GET /users/search            req.query.pan                            PAN
    23:43  PUT /users/:id               req.params.id                            -
    27:43  PATCH /users/:id/kyc         { body: { aadhaar } } = req              AADHAAR
    10:22  -> orm_write prisma.user.create model user
                <- req.body: email  EMAIL
                <- req.body: phone as mobile  MOBILE
    11:3   -> logger    logger.info
                <- req.body: email  EMAIL
```

Read lines: `line:column`, the route (or `(controller)` when the handler is not passed to a route call in the same file), the read as written, and the element the field name points at (from the shared column-name dictionary, `-` if none).

Sink lines (`->`): position, sink type, the call as written, and the Prisma model or the destination host. The `<-` lines under a sink are the request fields that reach it; `as mobile` names the local variable the value passed through.

| Option | Meaning |
|---|---|
| `--source NAME` | Track `body`, `query`, `params`, `headers` or `cookies`. Repeatable. Default: `body`, `query` and `params` |
| `--pii-only` | Hide fields whose name does not point at an element, and sinks that no such field reaches |
| `--json` | Print `code_field` and `code_sink` Findings (contract v0.1.0) instead of text |
| `--out FILE` | Write the JSON Findings to a file |

`node_modules`, `dist`, `build`, `coverage` and `.d.ts` files are skipped.

## What counts as a handler

- A function passed to a route call: `app.get|post|put|patch|delete|all|use(...)`, on any router object, including `router.route('/x').post(fn)`. Its first parameter is the request, whatever it is called. For 4-parameter error middleware `(err, req, res, next)` it is the second.
- Any function whose first parameter is named `req` or `request`. This catches controllers that are exported from one file and mounted in another.

## Source shapes it understands

| Code | Reported field |
|---|---|
| `req.body.user.name` | `user.name` |
| `req.body?.email`, `req.body["email"]` | `email` |
| `req.params.id`, `const { userId } = req.params` | `id`, `userId` |
| `req.body.items.map(...)` | `items` (the method is not a field) |
| `const { email, phone: mobile, pin = "" } = req.body` | `email`, `phone`, `pin` |
| `const { address: { city } } = req.body` | `address.city` |
| `({ body: { aadhaar } }, res) => ...`, `const { body: { pan } } = req` | `aadhaar`, `pan` |
| `const b = req.body; b.dob` | `dob` (one level of aliasing) |
| `create({ data: req.body })`, `{ ...rest } = req.body`, `req.body[key]` | whole object (no field) |

## Sinks

| Type | Calls | Extra detail |
|---|---|---|
| `orm_write` | `prisma.<model>.create`, `createMany`, `createManyAndReturn`, `update`, `updateMany`, `upsert` | the model accessor, e.g. `user` |
| `logger` | `console.log/info/warn/error/debug/trace`; `.info/warn/error/debug/trace/fatal/verbose/http/silly/log` on a winston or pino logger | |
| `http_out` | `fetch(url)`, `axios(config)`, `axios.get/post/put/patch/delete/head/options/request(url)`, the same methods on an `axios.create()` instance | the destination host, when it is literal |

A Prisma client is a receiver named `prisma`, `db` or `tx` (a transaction), `this.prisma`, or any name assigned from `new PrismaClient()` in the same file. A logger is a receiver named `logger`, `log`, `winston` or `pino`, any name ending in `logger` (`appLogger`, `this.logger`, `req.log`), or a name assigned from `winston.createLogger()` or `pino()` in the same file. Reads such as `prisma.user.findMany()` are not sinks.

The host is taken from a string URL, from a template string when the host comes before any `${...}` (`` `https://sms.example.in/send/${id}` ``), from `axios({ url })`, or from the instance's literal `baseURL` for a relative URL. Otherwise it is left empty.

## Flows

A request field reaches a sink when the read sits in the call's arguments, or when a local variable bound to the read is used there:

| Code | Flow |
|---|---|
| ``logger.info(`new user ${req.body.email}`)`` | `email -> logger.info` |
| `const { phone: mobile } = req.body; prisma.user.create({ data: { mobile } })` | `phone -> prisma.user.create` via `mobile` |
| `const pan = req.query.pan; axios.post(url, { pan })` | `pan -> axios.post` via `pan` |
| `axios.post(url, req.body)` | whole body `-> axios.post` |

Only this direct, one-step case is followed. A value passed to another function, reassigned, or stored in an object first is not traced yet (function summaries are ROADMAP W9–W12).

## Prisma schema: fields to tables and columns

`datatrail prisma-map PATH` reads every `.prisma` file under PATH and prints where each model field is stored (FR-10). It works for a single `prisma/schema.prisma` and for a multi-file `prisma/schema/` folder, which is read as one schema.

```
prisma/schema/contact.prisma
  Contact.fullName   -> crm.contacts.full_name
  Contact.phone      -> crm.contacts.phone
  Contact.birthDate  -> crm.contacts.birth_date
```

| Schema | Result |
|---|---|
| `email String` in `model User` | `User.email -> User.email` |
| `@@map("users")` on the model | table `users` |
| `@map("mobile_no")`, `@map(name: "mobile_no")` on a field | column `mobile_no` |
| `@@schema("crm")` | `crm.contacts...` (multi-schema databases) |
| `posts Post[]`, `author User @relation(...)` | skipped: a relation has no column of its own; its foreign key field (`authorId`) does |
| enums, `Unsupported("...")`, lists, `view` blocks | kept as columns |

`--json` prints each field with its model, table, column, type, `optional`, `is_list`, file, line and schema. Comments are ignored, but `//` inside a string (a URL default) is not mistaken for one.

When `scan-code` finds a Prisma write and the scanned folder has a schema, it names the table too: `prisma.user.create model user -> table users`. Client accessors map to models by Prisma's rule: `prisma.userProfile` is `model UserProfile`.

## Findings

With `--json`:

- Each read whose field name points at an element becomes a Finding with `location.kind = "code_field"`.
- Each sink that such a field reaches becomes a Finding with `location.kind = "code_sink"`, its `sink_type` and `host`, one per element. For example, EMAIL at `logger.info` feeds the `SEC-LOG-PII` rule.

Both carry `evidence.name_hint = true` and the detectors' name-only confidence (0.5).

## Run on a real repository

**Demo (SCRUM-21):** on [gothinkster/node-express-prisma-v1-official-app](https://github.com/gothinkster/node-express-prisma-v1-official-app), app #1 in `eval/apps.md`, pinned at commit `6ac99ea`, the scanner finds 20 request-field reads, 11 sinks (10 Prisma writes, each resolved to its table) and all 22 columns of the 4 Prisma models. It finds no direct flows, because every controller hands the request to a service in another file. The full output and the explanation are in [demo/realworld-prisma](demo/realworld-prisma/README.md).

The earlier Week 0 spike ran on a sibling repository. On [gothinkster/node-express-realworld-example-app](https://github.com/gothinkster/node-express-realworld-example-app) (commit `30b68e1`, Express + Prisma + TypeScript), with `body` and `query` tracked, the scanner found 38 files and 9 reads, for example `POST /users -> req.body.user` and `POST /articles/:slug/comments -> req.body.comment.body`.

None of them are flagged as personal data, and that is a real limitation: the controller passes the whole `req.body.user` to a service that destructures `email` and `password` in another function. Following that needs the one-level interprocedural function summaries planned for W9–W12.

## Known limits

- No interprocedural flow yet (see above), and aliasing is one level deep inside the handler.
- Clients and loggers are recognised by name, file by file: one imported under an unusual name is missed.
- A route whose handler is a named function defined elsewhere (`router.post('/u', createUser)`) is found through the `req`/`request` parameter-name rule only.
- `(req.body as any).email` and `req.body!.email` are reported as whole-object reads.
- NestJS/Fastify decorators (`@Body()`) are not handled.
