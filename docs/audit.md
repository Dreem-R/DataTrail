# DataTrail Audit: demo script, results and limits

## Before you present

1. Start it: `datatrail audit-ui`, then open http://127.0.0.1:8400.
2. Run PaisaPal once, including **Fix it and attack again**, so everything is warm.
3. Click the DataTrail logo to go back to the start screen.
4. Press F11 for full screen. Keys `1` to `4` switch tabs.

The demo apps need no internet. Only a GitHub link does.

## The demo (about two minutes)

| Do | Say |
|---|---|
| On the start screen, move the mouse over the city: the magnifying glass follows and shows hidden records | "Anyone can now build an app with AI in a weekend. Many use Supabase or Firebase, where the browser talks straight to the database. One missing rule and every user's data is public. PaisaPal is a small loan app we wrote with typical mistakes." |
| Click **PaisaPal** | "DataTrail only has the code. It is rebuilding the app's database in a sandbox, filling it with 25 made-up people, and now it is trying to steal their data." |
| **Attack** tab | "Not logged in, no password, and these are Aadhaar and PAN numbers. This is not a warning. It is the result of a real query. And look at `loans` and `support_tickets`: those are written correctly, so it leaves them alone." |
| **Data map**, click **Browser console** | "The Aadhaar number is typed in one file, passed to a second, and printed in a third. We follow it the whole way." |
| **DPDP duties** | "Each problem is tied to the section of the Act. For weak security the penalty can go up to 250 crore rupees. These duties apply from 13 May 2027." |
| **Attack**, then **Fix it and attack again** | "It writes the fix, applies it, and repeats the same attack. 25 people's records before, zero after, and the owners can still see their own data." |
| Stop on the before and after table and the **Case closed** stamp | "A warning says something may be wrong. We prove it, fix it, and prove the fix." |

If there is time, open **TutorNest**: a Firebase app that sends children's details to Google Analytics and Meta, which section 9(3) is about.

## Results

**Who can read a table? (30 hand-labelled policies, `python eval/policy_benchmark.py`)**

| Method | Precision | Recall | Missed | False alarms |
|---|---|---|---|---|
| Check that row-level security is on | 0.75 | 0.18 | 14 of 17 | 1 |
| Also look for `using (true)` | 0.60 | 0.35 | 11 of 17 | 4 |
| DataTrail: rebuild and attack | 1.00 | 1.00 | 0 of 17 | 0 |

Say this with it: we wrote the 30 cases, and the two baselines are simple ones we also wrote. It shows why running the rules beats reading them. It does not measure any product, and it is not an accuracy figure for real apps.

**Demo apps** (`tests/audit/test_audit_demo.py`): the audit finds exactly the problems listed in `demo/ground_truth.json`, with nothing extra among tables, logs and outside companies. The generated fixes close 5 of 5 holes in PaisaPal (four shown by attack, one file bucket read from its setting) and 4 of 4 in TutorNest (in our rules simulator). After saving the PaisaPal fix into the app, a fresh audit finds no open table.

**Trial on real apps** (`eval/study.py`). We picked 34 public Supabase and Firebase repositories at random from a GitHub search for personal-data words, and audited their code only. 33 downloaded, and all 33 finished. 24 of them held personal data and had a database setup we could test: 21 Supabase, 3 Firebase.

| In the 24 apps we could test | Apps |
|---|---|
| A stranger can read contact or identity details | 5 of 21 Supabase, 0 of 3 Firebase |
| Not strangers, but anyone who signs up can read other people's | 3 more of the 24 |

We checked each of these eight against the app's own SQL or rules by hand. The five open to strangers were:

1. a tuition centre: students' names and birth dates, parents' phone numbers, staff addresses
2. a health app: names, birth dates, addresses and phone numbers, because its "emergency access" setting is on by default
3. a shopping app: customers' names, phone numbers and addresses
4. a college system: lecturers' and other users' names and emails
5. a quiz: the emails of people who took it

What to say with it:

- The sample is small and was chosen with personal-data search words, so it does not describe all apps.
- It is about the code in the repository. The live app may be set up differently, and we did not look.
- We checked what DataTrail called open. We did not check everything it called safe, so there may be leaks it missed.
- The trial found mistakes in DataTrail, which we fixed and tested: the "ordinary user" sometimes had a staff record, and shop addresses, IP addresses and group names were counted as personal details. The counts above are after those fixes.
- Do not quote the log, outside-company or missing-notice counts. We spot-checked the log findings and some were wrong.

We do not name these apps anywhere, because they may have real users.

## What is different here

We have not found another tool that does all three of these together, but we have not searched every product, so say it that way.

- **Testing instead of reading.** The app's own migrations are replayed in a real PostgreSQL engine and then attacked, so views, functions, grants and combined policies are tested by the database itself.
- **Personal data, not just open tables.** It knows which columns hold Aadhaar, PAN or UPI IDs, follows them across files, and ties them to DPDP duties.
- **A fix that is checked**, both for closing the leak and for keeping the app working for owners.

## Questions you may get

**Did you try it on real apps?** Yes, on the code of 33 public apps. In 5 of the 21 Supabase apps we could test, a stranger could read people's contact or identity details, and we confirmed each one by hand. The trial also exposed mistakes in our own tool, which we fixed.

**Doesn't Supabase already warn about this?** Yes, its Security Advisor warns when row-level security is off. It does not say whose Aadhaar is exposed, follow the data into logs and other companies, or map it to the DPDP Act.

**Is it legal to test apps like this?** We never touch the live app. We read the code and attack our own copy, filled with invented people.

**Are those real Aadhaar numbers?** No. They are generated with a valid check digit so they look right.

**Does a clean result mean the app is DPDP compliant?** No. Code cannot show contracts, notices on paper or how staff behave. We report risks, not compliance.

**Why not ask an AI to review the code?** An AI gives an opinion that can change each time. This gives the same answer every time, with evidence. No AI model is used in the audit.

## Background reading

We have only read excerpts of these. Read the originals before citing them.

- [Understanding the (In)Security of Vibe-Coded Applications](https://arxiv.org/abs/2606.23130): 200 apps studied, 91% had at least one vulnerability, and broken access control was the largest group (about 29%).
- CVE-2025-48757: missing row-level security in apps made with Lovable. Secondary sources report 170 of 1,645 apps affected.
- [Static analysis of Firebase access control (FBK preprint)](https://cris.fbk.eu/retrieve/ddb241a5-8518-ba8a-e053-3a05fe0afd55/smds_preprint.pdf).
- [Supabase change to default table access](https://supabase.com/changelog/45329-breaking-change-tables-not-exposed-to-data-and-graphql-api-automatically): new tables are no longer exposed automatically (new projects since 30 May 2026, all projects from 30 October 2026). Existing tables keep their access, so older apps are still at risk. An evaluator may raise this.

## Limits to admit

- It needs the migrations (or rules file) in the repository. If tables were made by hand in the dashboard, it can only check the code.
- A live project can differ from its migrations.
- If a security statement in the migrations cannot be replayed, the table is marked Unclear.
- Very large apps can take minutes. Try any GitHub link before you show it.
- Firebase rules run in our own simulator, not Google's emulator. Rules it cannot decide are marked as unknown.
- Personal data is recognised from column and variable names, so a column called `field_7` is missed.
- Data flow covers JavaScript and TypeScript only.
- Notice, consent and deletion checks mean "we could not find it", not "it does not exist".
- The order of seriousness is ours. The Act has no category of sensitive data.
- The fix for a file bucket with no owner in its paths closes it completely; the app must then use signed links.
