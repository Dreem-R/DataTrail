# DataTrail — Roadmap

DPDP data discovery and lineage: find personal data in code, databases and logs, join it into one graph, and check the graph against a DPDP rule pack.

- **Team:** Thomas (code analysis) · Ruchak (detection & data stores) · Dhanvant (platform) · Parthiv (product & evaluation)
- **Calendar:** Week 0 (now) → W1 starts **Mon 14 Dec 2026** → W22 ends **Sun 16 May 2027**
- **Legal anchor:** DPDP Act 2023 (`act_doc.pdf`), plus the DPDP Rules 2025, which we still need to download. Main obligations apply from **13 May 2027**.

---

## 0. Scope locked now (so it doesn't creep later)

| Decision | Choice | Why |
|---|---|---|
| Database | **PostgreSQL first**; MySQL only after the W8 gate | Half the connector work, same demo |
| Code stack | **Express + TypeScript/JavaScript** | tree-sitter JS/TS grammars are mature |
| ORM | **Prisma** (Sequelize later, if at all) | `schema.prisma` is declarative: field→table→column comes from parsing a file, not running JS |
| Data elements (MVP) | 10, listed in §3 | Each gets a validator, a column-name dictionary and tests |
| Logs | Moved to **Advanced** (W9–12) | DB plus code is enough for the W8 demo |
| Out of scope | Consent portal, notice UI, DSAR web forms, Consent Manager | Compliance-suite creep is our biggest risk |

**Contract-first rule:** no scanner code merges until the **scan-result JSON schema** (§2) is agreed. Every module depends on it.

---

## 1. Week 0 — start now (23 Nov → 13 Dec 2026)

Goal: on 14 Dec everyone can code against a shared repo, a shared schema and shared test data.

| Owner | Task | Done when |
|---|---|---|
| All | Repo layout (§6), branch protection, PR template, CODEOWNERS, pre-commit (ruff, black, eslint, prettier) | First PR merged through review |
| All | Read Act Ch. II–III (s.4–15) and the Schedule; download the **DPDP Rules 2025** | Each person can explain s.8(5), 8(7), 11, 12 and 16 |
| Dhanvant | `docker compose up` brings up Postgres + Redis + FastAPI `/health`; GitHub Actions CI runs pytest | CI green on `main` |
| Dhanvant + all | Draft `schemas/scan-result.schema.json` v0 and graph node/edge tables | Reviewed and merged by all four |
| Ruchak | Spike: Verhoeff (Aadhaar), PAN, GSTIN check character, Luhn, all with unit tests | `pytest detectors/` passes ≥40 cases |
| Thomas | Spike: tree-sitter parses one Express route and prints every `req.body.*` / `req.query.*` access | Script runs on a real repo |
| Parthiv | Synthetic data generator: Faker `en_IN` + valid Aadhaar/PAN/GSTIN + hard negatives (12-digit order IDs, invoice numbers) | `make seed` fills a Postgres DB with ground truth saved alongside |
| Parthiv | Shortlist 10 open-source Express + Prisma apps; pick 3 to seed | List in `eval/apps.md` with licence and LOC |
| Parthiv | Line up 3–5 startup engineers for interviews in W1–2 | Names and dates fixed |

---

## 2. Interfaces to freeze in W3–4

**Finding (scanner → platform).** Metadata only, never raw values:
```json
{
  "scan_id": "uuid", "scanner": "db|code|log", "scanner_version": "0.1.0",
  "element": "AADHAAR", "confidence": 0.93,
  "location": { "kind": "column", "db": "app", "schema_name": "public", "table": "users", "column": "aadhaar_no" },
  "evidence": { "sampled_rows": 500, "matches": 212, "validator": "verhoeff", "name_hint": true },
  "value_signature": { "minhash": [/* 128 ints over salted hashes */], "salt_id": "k1" }
}
```
`location.kind` is `column | code_field | code_sink | log_file`. For code: `file`, `line`, `symbol`, `sink_type` (`orm_write | logger | http_out | response`), `host`.

**Graph.** `nodes(id, kind, ref, element[])` and `edges(src, dst, kind, confidence, evidence)`, where edge kinds are `flows_to | stored_in | same_values | logged_to | sent_to`. Query with recursive CTEs.

**Plugin interfaces.** `Detector.detect(values, column_name, neighbours) -> Match[]` and `LanguageFrontend.parse(path) -> FlowFacts`.

---

## 3. Detector set (MVP = first 10)

| # | Element | Validation | Hard negatives to test |
|---|---|---|---|
| 1 | Aadhaar | 12 digits, first digit 2–9, **Verhoeff** | Order IDs, timestamps (about 1 in 10 random numbers pass Verhoeff, so column context is required) |
| 2 | PAN | `AAAAA9999A`; 4th char in `PCHFATBLJG` | Product SKUs |
| 3 | Mobile (+91) | `[6-9]\d{9}`, optional `+91`/`0` | 10-digit IDs |
| 4 | Email | RFC-lite regex | `noreply@`, system addresses |
| 5 | UPI ID | `name@psp` with a known PSP handle list | Emails |
| 6 | IFSC | `AAAA0XXXXXX` | — |
| 7 | Bank account no. | 9–18 digits **plus** column-name context only | Any long number |
| 8 | Card number | 13–19 digits, **Luhn**, IIN ranges | — |
| 9 | Date of birth | Date in a plausible range + name hint (`dob`, `janm_tithi`) | `created_at` |
| 10 | Name / address / PIN code | Column dictionary incl. Hinglish (`naam`, `pata`, `pita_ka_naam`) + spaCy NER on free text | City lookup tables |
| 11 | GSTIN | 15 chars, embedded PAN, check character | — |
| 12 | IP address / device ID | v4/v6 parse | Version strings |

Confidence = validator pass rate × name-hint weight × neighbour-column weight. Document the weights; the ablation in W16–18 tests them.

**Sampling:** `P_miss = (1 − p)^n`. With p = 0.01 and n = 500 this is about 0.66%. Use `TABLESAMPLE SYSTEM` and fall back to `ORDER BY random() LIMIT n` on small tables. Log the n used per column.

---

## 4. DPDP rule pack — what the Act lets us check

The Act (`act_doc.pdf`) and the DPDP Rules 2025 (G.S.R. 846(E)) map onto these graph rules. Severity follows the Act's penalty Schedule. Numeric values come from [`rules/params.yaml`](rules/params.yaml).

| Rule ID | Act / Rules | What DataTrail checks | Severity / max penalty |
|---|---|---|---|
| `SEC-LOG-PII` | s.8(5); Rule 6(1)(a) | Aadhaar/PAN/card/mobile reaching a logger sink or log file | High · ₹250 cr |
| `SEC-PLAINTEXT` | s.8(5); Rule 6(1)(a) encryption, masking or tokens | Aadhaar/card/bank columns stored without encryption, masking or tokenisation (high entropy vs raw) | High · ₹250 cr |
| `SEC-HTTP-OUT` | s.8(5) | PII sent to a `http://` (non-TLS) outbound host | High · ₹250 cr |
| `BREACH-BLAST` | s.8(6); Rule 7 (Principals without delay, Board report in 72 h) | Feature, not a violation: given a compromised table or service, list affected elements and principals | ₹200 cr if notice is missed |
| `RET-NO-TTL` | s.8(7)–(8); Rule 8 | PII table with no `deleted_at`, TTL job or declared retention | Medium · ₹50 cr |
| `RET-EXCEEDED` | s.8(8); Rule 8(1), Third Schedule | Rows older than the declared retention, or inactive > 3 years for e-commerce/social media (≥ 2 crore users) and gaming (≥ 50 lakh) | Medium · ₹50 cr |
| `RET-TOO-SHORT` | s.8(5), 8(7); Rule 6(1)(e), Rule 8(3) | Log rotation, TTL or purge job that deletes personal data, traffic data or processing logs before 1 year | Medium · ₹50 cr |
| `PROC-UNDECLARED` | s.8(2) processors only under contract | Outbound sink host missing from `processors.yaml` | Medium · ₹50 cr |
| `ACCESS-SHARING` | s.11(1)(b) right to know who data was shared with | Generated: every third-party sink per element, a ready answer for access requests | Report |
| `ERASE-CASCADE` | s.12(3) + s.8(7)(b) erasure includes processors | Rights planner: erasure plan must cover every column **and** every processor that received the data | Medium · ₹50 cr |
| `CHILD-TRACK` | s.9(3); Rule 12, Fourth Schedule | DOB/age/class/grade columns plus analytics or ad SDK sinks in the same flow (edtech). Schools may track for education or safety, never for ads | High · ₹200 cr |
| `CHILD-CONSENT` | s.9(1); Rule 10 | Minors' data present but no consent or guardian field found | High · ₹200 cr |
| `XB-TRANSFER` | s.16; Rule 15, Rule 13(4) | Sink host resolved outside India. **Info** by default; **High** only if the country is on a notified restricted list | Info / ₹50 cr |
| `MIN-UNUSED` | s.6(1) limited to what is necessary | Field collected from a request, stored, and never read by any other code path | Low (advisory) |
| `NOTICE-GAP` | s.5(1)(i); Rule 3(b) itemised notice | Element in the inventory but missing from the declared `purposes.yaml` | Low |

**Things to get right in the report and viva:**
- The Act has **no "sensitive personal data" category** (unlike earlier drafts). Our high-risk ranking is our own design choice, based on the penalty Schedule and sector laws (Aadhaar Act s.29, RBI payment-data localisation). Say this openly.
- s.16 and Rule 15 work as a **negative list**: transfers abroad are allowed, subject to any orders the Government issues about foreign States. Only Significant Data Fiduciaries may face localisation of specified data (Rule 13(4)), and none is specified yet. So "sink outside India" alone is **not** a violation. The selection report's wording needs this fix. For fintech, RBI's payment-data localisation is the stricter rule, so make that a separate sector rule pack.
- s.3(c)(ii): publicly available data is out of scope. s.17 lists exemptions. The rule pack should allow `exempt: true` with a reason.
- Prescribed values (72-hour Board report, 90-day grievances, 1-year minimum log retention, 3-year inactivity erasure, 48-hour pre-erasure notice) come from the **DPDP Rules 2025** and live in `rules/params.yaml` with rule citations. Never hard-code them.
- Retention cuts both ways. Rule 8(3) requires keeping personal data, traffic data and logs for **at least 1 year**, so a 30-day log rotation is a finding too, not only data kept too long.
- Commencement (Rule 1): the obligations we check (Rules 3, 5–16) apply 18 months after the 13 Nov 2025 publication, i.e. from May 2027. Consent Manager registration (Rule 4) applied after 12 months.

Rule file shape:
```yaml
id: SEC-LOG-PII
version: 1
cite: "DPDP Act 2023 s.8(5); Schedule item 1"
severity: high
match:
  path: { from: { element_in: [AADHAAR, PAN, CARD, MOBILE] }, to: { kind: log_file }, via: [flows_to, logged_to] }
message: "{element} reaches log {to.ref} via {path}"
```

---

## 5. Week-by-week plan

### Phase 1 — Research & requirements (W1–2 · 14–27 Dec)
- **All:** read the Rules. ✅ Prescribed values extracted into `rules/params.yaml` with citations (Ruchak).
- **Parthiv:** 3–5 interviews (questions: Where is PII? Who asks for it? Do you log request bodies?). Freeze 10 ground-truth apps.
- **Thomas:** inventory of Express patterns in the 10 apps (`req.body`, destructuring, `prisma.x.create`, `winston`/`pino`, `axios`/`fetch`).
- **Ruchak:** finish all 12 validators with tests; column-name dictionary v1 (English + Hinglish).
- **Dhanvant:** auth stub, job model (`scan → findings → graph`), RQ worker skeleton.

### Phase 2 — Architecture & design (W3–4 · 28 Dec–10 Jan)
- Freeze §2 schemas (v1) and the labelling guide (what counts as PII per element and per location).
- **Parthiv:** label ground truth for the 3 seeded apps; write the threat model for DataTrail itself (it sees the customer's most sensitive data).
- **Thomas:** def-use design over tree-sitter ASTs; decide the worklist and the format of function summaries.
- **Dhanvant:** graph tables and rule-engine design (YAML → SQL recursive CTE).

### Phase 3 — MVP (W5–8 · 11 Jan–7 Feb)
| Week | Thomas · code | Ruchak · detection | Dhanvant · platform | Parthiv · product |
|---|---|---|---|---|
| W5 | Sources: request fields | PG connector (read-only role), sampling | Ingest API for findings | Dashboard shell (Vite + React) |
| W6 | Intra-procedural taint → ORM sinks | Confidence scoring, name hints | Store findings, scan history | Inventory table + filters |
| W7 | Logger + `axios`/`fetch` sinks; Prisma schema parse | Hard-negative tuning (order IDs) | CSV/PDF export | Seed 3 demo apps end to end |
| W8 | CLI `datatrail scan-code` | CLI `datatrail scan-db`; MySQL if ahead | Docker Compose one-command deploy | Demo script + recorded run |

**🚦 Gate W8 (7 Feb):** scan a seeded app's DB + code and show the inventory in the UI with no raw values stored. Target column-detection F1 ≥ 0.85 on seeded data.

### Phase 4 — Integration ⚠ high risk (W9–12 · 8 Feb–7 Mar)
- **Thomas:** code field → Prisma model → physical column edges; one level of interprocedural flow via function summaries.
- **Ruchak:** MinHash over salted hashes (`datasketch`) for column↔column edges; log scanner with an Aho–Corasick prefilter.
- **Dhanvant:** lineage builder; rule engine running the 6 High rules first.
- **Parthiv:** Cytoscape graph view; lineage ground truth for the 3 apps.

**🚦 Gate W12 (7 Mar):** lineage edges correct on 3 seeded apps (edge precision ≥ 0.8). If this fails, cut interprocedural flow and the second language. Do not cut evaluation.

### Phase 5 — Advanced features (W13–15 · 8–28 Mar)
- **Thomas:** GitHub Action "privacy diff": new flows and new elements per PR.
- **Dhanvant:** rights-request planner (email or phone → SELECT/DELETE plan + processor list, dry run only); retention checker.
- **Ruchak:** remaining rules (`RET-*`, `PROC-*`, `CHILD-*`); MySQL if not done.
- **Parthiv:** reports for findings and the s.11 "who has my data" answer.
- Python/FastAPI frontend **only if** Gate W12 passed on time.

### Phase 6 — Testing & evaluation (W16–18 · 29 Mar–18 Apr)
- Per-element P/R/F1 vs **Presidio (India recognisers enabled)** and a **regex-only** baseline.
- Code-flow recall vs **Privado OSS** on the same apps.
- Ablation: no checksum / no name hint / no neighbours.
- Sampling: measured vs predicted `P_miss`.
- Throughput and DB load (queries per second, p95 latency on the production DB while scanning).
- Pilots with 1–2 startups, scanner running inside their network.

### Phase 7 — Optimisation & deployment (W19–20 · 19 Apr–2 May)
- Profiling, incremental code scans, bounded parallel column scans.
- Security review against the W3–4 threat model; RBAC, audit log, TLS.
- Public demo instance (Oracle Always Free); docs site.

### Phase 8 — Report & demo (W21–22 · 3–16 May)
- Results chapter with real numbers; fill the resume line.
- Two rehearsed demo runs on a seeded app, plus a recorded backup.

---

## 6. Repo layout

```
src/datatrail/
  common/        # shared contract: Element names, Finding model (all four review)
  detectors/     # Ruchak: validators, dictionaries, NER
  scanner/
    code/        # Thomas: tree-sitter frontends, taint engine, prisma resolver
    db/          # Ruchak: connectors, sampler
    logs/        # Ruchak
  platform/      # Dhanvant: FastAPI, RQ workers, lineage builder, rule engine
rules/           # YAML rule pack + params.yaml (Rules citations)
dashboard/       # Parthiv: React + Cytoscape
eval/            # Parthiv: apps.md, labels/, benchmark scripts
schemas/         # JSON schema generated from the Finding model
deploy/          # docker-compose, Dockerfiles
docs/adr/        # design decisions
tests/
.github/workflows/
```
`platform` is a subpackage on purpose: a top-level `platform` package would shadow Python's standard library (see `docs/adr/0001`).

## 7. How we work

- **Monday, 30 min:** each person says what shipped, what's next and what blocks them. **Friday:** merge window and a short demo every two weeks.
- Every PR needs one reviewer. Detector and rule PRs must add tests. The labelled corpus runs in CI from W6.
- Track work on a GitHub Project board with one issue per row in the tables above.
- Write each design decision as a short ADR in `docs/adr/`. These become report chapters.

## 8. Top risks

| Risk | Early signal | Response |
|---|---|---|
| JS taint precision (callbacks, spread, ORM indirection) | W7 recall < 0.6 on seeded apps | Measure and document the limit. Precision claims stay honest |
| Scope creep into a compliance suite | Anyone starts a "consent page" | Point to §0. It's out |
| Aadhaar false positives | Order-ID columns flagged | Verhoeff + name hint + neighbours; ablation proves it |
| Schema churn between devs | Breaking changes after W4 | Version the schema; contract tests in CI |
| Demo fails on an odd live DB | — | Always demo on a seeded app; keep a recorded run |
