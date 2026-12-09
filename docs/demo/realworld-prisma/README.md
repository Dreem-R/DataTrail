# Demo: scanning a real Express + Prisma app (SCRUM-21)

The code scanner was run on app #1 of [`eval/apps.md`](../../../eval/apps.md), the RealWorld backend built with Express and Prisma.

| | |
|---|---|
| App | [gothinkster/node-express-prisma-v1-official-app](https://github.com/gothinkster/node-express-prisma-v1-official-app) |
| Commit | `6ac99ea5aeadc4e001dd4d6933c2e269f878a969` (20 Jan 2022, "fix: prettify") |
| Licence | MIT |
| Stack | Express 4, Prisma 2.29, TypeScript; one `prisma/schema.prisma` |
| Scanned on | 7 Dec 2026, DataTrail scanner 0.1.0 |

Only our output is stored here: file paths, line numbers, routes, field names and table/column names. No code from the app is copied, and the scanner never ran it.

## Reproduce

```powershell
git clone https://github.com/gothinkster/node-express-prisma-v1-official-app app
git -C app checkout 6ac99ea5aeadc4e001dd4d6933c2e269f878a969
cd app
datatrail scan-code . > scan-code.txt
datatrail scan-code . --out findings.json
datatrail prisma-map . > prisma-map.txt
datatrail prisma-map . --json > prisma-map.json
```

## Results

| What | Count | Where |
|---|---|---|
| Files parsed | 29 | |
| Request-field reads (sources) | 20 | [scan-code.txt](scan-code.txt) |
| Reads whose name points at personal data | 3 | `req.params.username` on the three `/profiles/:username` routes (NAME) |
| Sinks | 11 | 10 Prisma writes and 1 `console.info` |
| Prisma writes resolved to a table | 10 of 10 | `prisma.user.*` -> `User`, `prisma.article.*` -> `Article`, `prisma.comment.create` -> `Comment` |
| Prisma models and columns | 4 models, 22 columns | [prisma-map.txt](prisma-map.txt), [prisma-map.json](prisma-map.json) |
| Direct field-to-sink flows | 0 | see below |
| Findings (`--json`) | 3 `code_field` | [findings.json](findings.json) |

What the scanner shows on this app:

- **Every entry point for client data, by route.** For example, `POST /users` reads `req.body.user`, `PUT /articles/:slug` reads `req.body.article` and `req.params.slug`, and `POST /articles/:slug/comments` reads `req.body.comment.body`.
- **Every place the app writes to the database, with the table.** For example, `prisma.user.create` in `src/services/auth.service.ts:60` writes to table `User`, and `prisma.comment.create` in `src/services/article.service.ts:464` writes to `Comment`.
- **Where personal data is stored.** The schema map lists the `User` table's columns `email`, `username`, `password`, `image` and `bio`.

## Why no flows were found

The app is layered: a route handler passes the whole request object to a service in another file, and the service writes it.

```
src/controllers/auth.controller.ts:16    POST /users reads req.body.user, passes it to createUser(...)
src/services/auth.service.ts:38-60       createUser(input) takes input.email, then prisma.user.create({ data: { email, ... } })
prisma/schema.prisma                     User.email -> column User.email
```

The scanner finds all three pieces, but the flow linker only follows a value inside one handler. Connecting them needs the one-level interprocedural function summaries planned for ROADMAP W9–W12: record that `createUser`'s first parameter reaches `prisma.user.create`, then apply that at the call in the controller. Once that is in place, this app should produce `req.body.user.email -> prisma.user.create -> User.email`. This is the recall check the RealWorld app was chosen for in `eval/apps.md`.

## Files

| File | Contents |
|---|---|
| [scan-code.txt](scan-code.txt) | `datatrail scan-code` text output: sources and sinks by file |
| [scan-code.summary.txt](scan-code.summary.txt) | the summary lines both commands print |
| [findings.json](findings.json) | `code_field` Findings (contract v0.1.0) |
| [prisma-map.txt](prisma-map.txt) | `model.field -> table.column` for all 22 columns |
| [prisma-map.json](prisma-map.json) | the same map with types, optionality and line numbers |
