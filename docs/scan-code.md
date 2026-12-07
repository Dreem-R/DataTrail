# Scanning code for request fields

`datatrail scan-code` parses an Express app's JavaScript and TypeScript with tree-sitter and lists every place a handler reads data sent by the client (`req.body.*`, `req.query.*` and `req.params.*` by default). These reads are the **sources** the taint engine will follow to ORM, logger and HTTP sinks (ROADMAP W5–W7). This is the Week 0 spike.

Only file paths, line numbers, route labels and field names come out. The scanner never runs the code and never sees values.

## Install and run

```powershell
pip install -e ".[dev,code]"
datatrail scan-code path\to\express-app
```

```
src/routes/users.ts
     9:17  POST /users                  { email } = req.body                     EMAIL
    16:15  GET /users/search            req.query.pan                            PAN
    17:16  GET /users/search            req.query?.["city"]                      -
    27:43  PATCH /users/:id/kyc         { body: { aadhaar } } = req              AADHAAR
```

Columns: `line:column`, the route (or `(controller)` when the handler is not passed to a route call in the same file), the read as written, and the element the field name points at (from the shared column-name dictionary, `-` if none).

| Option | Meaning |
|---|---|
| `--source NAME` | Track `body`, `query`, `params`, `headers` or `cookies`. Repeatable. Default: `body`, `query` and `params` |
| `--pii-only` | Hide fields whose name does not point at an element |
| `--json` | Print `code_field` Findings (contract v0.1.0) instead of text |
| `--out FILE` | Write the JSON Findings to a file |

`node_modules`, `dist`, `build`, `coverage` and `.d.ts` files are skipped.

## What counts as a handler

- A function passed to a route call: `app.get|post|put|patch|delete|all|use(...)`, on any router object, including `router.route('/x').post(fn)`. Its first parameter is the request, whatever it is called. For 4-parameter error middleware `(err, req, res, next)` it is the second.
- Any function whose first parameter is named `req` or `request`. This catches controllers that are exported from one file and mounted in another.

## Shapes it understands

| Code | Reported field |
|---|---|
| `req.body.user.name` | `user.name` |
| `req.body?.email`, `req.body["email"]` | `email` |
| `req.body.items.map(...)` | `items` (the method is not a field) |
| `const { email, phone: mobile, pin = "" } = req.body` | `email`, `phone`, `pin` |
| `const { address: { city } } = req.body` | `address.city` |
| `({ body: { aadhaar } }, res) => ...`, `const { body: { pan } } = req` | `aadhaar`, `pan` |
| `const b = req.body; b.dob` | `dob` (one level of aliasing) |
| `create({ data: req.body })`, `{ ...rest } = req.body`, `req.body[key]` | whole object (no field) |

## Findings

With `--json`, each read whose field name points at an element becomes a Finding with `location.kind = "code_field"`, `evidence.name_hint = true` and the detectors' name-only confidence (0.5). Taint flow to a sink will adjust that confidence later.

## Run on a real repository

On [gothinkster/node-express-realworld-example-app](https://github.com/gothinkster/node-express-realworld-example-app) (commit `30b68e1`, Express + Prisma + TypeScript): 38 files, 9 reads, for example `POST /users -> req.body.user` and `POST /articles/:slug/comments -> req.body.comment.body`.

None of them are flagged as personal data, and that is a real limitation: the controller passes the whole `req.body.user` to a service that destructures `email` and `password` in another function. Following that needs the one-level interprocedural function summaries planned for W9–W12.

## Known limits (spike)

- No interprocedural flow yet (see above), and aliasing is one level deep inside the handler.
- A route whose handler is a named function defined elsewhere (`router.post('/u', createUser)`) is found through the `req`/`request` parameter-name rule only.
- `(req.body as any).email` and `req.body!.email` are reported as whole-object reads.
- NestJS/Fastify decorators (`@Body()`) are not handled.
