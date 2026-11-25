# Ground-truth apps

Ten open-source Express + Prisma apps that the code scanner is evaluated on. Three are picked to seed with synthetic data and label first (W3–4), and all ten get the Express-pattern inventory (W1–2).

Checked on **25 Nov 2026** against the GitHub API. Every repo below has a `schema.prisma` and declares `express` in the backend's `package.json`. NestJS apps were dropped (for example `Ringyuki/shionlib`) because Nest's `@Body()` decorators are a different taint pattern from `req.body`.

| # | Repo | Licence | LOC (≈) | Uses Prisma? | PII it handles | Seeded? |
|---|---|---|---|---|---|---|
| 1 | [gothinkster/node-express-prisma-v1-official-app](https://github.com/gothinkster/node-express-prisma-v1-official-app) | MIT | 1.6k | Yes: `prisma/schema.prisma` | User email, username, bio, image; password hash | **Yes** |
| 2 | [Nerimity/nerimity-server](https://github.com/Nerimity/nerimity-server) | GPL-3.0 | 29k | Yes: `prisma/schema.prisma` (65 models) | Email, username, IP addresses (`BannedIp`, `ipAddress`), devices, push tokens, messages, audit logs; logs with `pino` | **Yes** |
| 3 | [sthsuyash/GharBikri](https://github.com/sthsuyash/GharBikri) | MIT | 1.1k (`server/`) | Yes: `server/prisma/schema.prisma` | Name, email, phone, street address, city; property visits | **Yes** |
| 4 | [operational-co/operational.co](https://github.com/operational-co/operational.co) | AGPL-3.0 | 10.5k (`backend/`) | Yes: `backend/prisma/schema.prisma` | First/last name, email, sessions, invoices, API keys | Reserve |
| 5 | [Louis3797/express-ts-auth-service](https://github.com/Louis3797/express-ts-auth-service) | MIT | 1.5k | Yes: `prisma/schema.prisma` | Email, name, refresh/reset/verification tokens | No |
| 6 | [MuhammedMagdyy/Taskora-API](https://github.com/MuhammedMagdyy/Taskora-API) | MIT | 3.6k | Yes: `src/database/prisma/schema.prisma` | Email, name, OTPs, refresh tokens | No |
| 7 | [MananGandhi1810/online-ide](https://github.com/MananGandhi1810/online-ide) | MIT | 2.6k (`backend/`) | Yes: `backend/prisma/schema.prisma` | Email, name, code submissions | No |
| 8 | [pablotanner/RealtorRocket](https://github.com/pablotanner/RealtorRocket) | None | 26k | Yes: `prisma/schema.prisma` | Tenant name, DOB, phone, email, street/zip; leases and rent payments | No (no licence) |
| 9 | [sonusindhu/scp-portal-app](https://github.com/sonusindhu/scp-portal-app) | None | 7.1k (`server-api/`) | Yes: multi-file `server-api/prisma/schema/` | Contact name, phone, birth date, address, email | No (no licence) |
| 10 | [satnaing/haru-api](https://github.com/satnaing/haru-api) | None | 6.8k | Yes: `prisma/schema.prisma` | Customer full name, email, phone, shipping address, zip; orders | No (no licence) |

**LOC** is an estimate: total bytes of `.ts`/`.js` source files (excluding `node_modules`, `dist`, `build`, migrations, generated code and `.d.ts`) divided by 32, from the GitHub tree API. Run `cloc` on the three seeded apps for exact numbers before they go into the report. For monorepos the count covers only the backend folder shown.

## Why these three are seeded

- **RealWorld (#1):** small, well-known and cleanly layered (routes → services → Prisma). It is the sanity check: if recall is low here, the taint engine is broken.
- **Nerimity (#2):** a real production chat server, about 20× bigger, with IP addresses, devices, tokens and a logger. It stresses interprocedural flow and the `SEC-LOG-PII` rule.
- **GharBikri (#3):** a small real-estate app with phone numbers and street addresses, the PII shape closest to our Indian demo data.

All three have licences that allow us to clone, run and publish results. If Nerimity proves too large for the W8 gate, swap in **operational.co (#4)**.

## Licence notes

- Apps without a licence (#8–#10) are "all rights reserved". We can read their code to inventory Express patterns, but we must not copy or redistribute it. Keep them out of the repo and reference them by URL and commit only.
- Pin each app to a commit SHA when it is seeded so the labels stay valid.

## Alternates

Vetted the same way, and usable if one of the above drops out:
[hamidukarimi/Hospital-template-backend](https://github.com/hamidukarimi/Hospital-template-backend) (no licence; patient phone/email, appointments),
[shohann/Ecommerce-API](https://github.com/shohann/Ecommerce-API) (no licence; orders, payment details),
[Am0stafa/Tickets-Sales-System](https://github.com/Am0stafa/Tickets-Sales-System) (no licence; Express + Prisma microservices),
[souravseal99/RoomMate](https://github.com/souravseal99/RoomMate) (custom licence; expenses, households).
