# Evaluation

Owner: **Parthiv**.

Synthetic data only. Never commit real personal data.

## Files

| File | What |
|---|---|
| `seed.py` | Builds the synthetic "demo fintech app" PostgreSQL database (`demo_fintech`) and prints a report. |
| `fintech_schema.py` | The five tables and the true label of every column. Single source of truth for the DDL and the answer key. |
| `ground_truth.json` | The answer key: which column holds which `Element`. Every benchmark scores against it. Generated from `fintech_schema.py`; don't edit by hand. |
| `synth_ids.py` | Generators for valid Aadhaar, PAN, GSTIN, IFSC, UPI, mobile, card and bank numbers, plus look-alikes. Standard library only. |
| `report.py` | Row counts, columns per element, and a cross-check of the data against `datatrail.detectors`. |
| `apps.md` | The 10 open-source Express + Prisma apps used as ground truth for the code scanner. |
| `out/` | Generated output (`report.md`). Gitignored. |

## Run it

```powershell
pip install -e ".[eval]"
$env:PGPASSWORD = "<your local postgres password>"
python eval/seed.py
```

This creates the `demo_fintech` database if needed, drops and recreates its five tables, fills them, and prints the report. Options:

- `--dsn postgresql://user@host:5432/demo_fintech` (or set `DATABASE_URL`). Default: `postgresql://postgres@localhost:5432/demo_fintech`.
- `--seed 42` gives the same rows every time. `--users 1000 --orders 3000 --tickets 400` set the size.
- `python eval/report.py` re-runs the report alone.
- `python eval/seed.py --write-ground-truth` regenerates `ground_truth.json` after a change to `fintech_schema.py`. The seed script and the tests refuse to run on a stale answer key.

## The dataset

| Table | Rows (default) | Personal data | Look-alikes (hard negatives) |
|---|---|---|---|
| `users` | 1,000 | `cust_name`, `pita_ka_naam`, `email_id`, `mob_no`, `alt_contact`, `janm_tithi`, `pata`, `pin`, `signup_ip`, `device_id` | `customer_no` (10 digits, 6-9 start), `app_ver` (4.12.1.3), `created_at` |
| `kyc_docs` | ~900 | `aadhaar_no`, `pan_no`, `gstin` | — |
| `orders` | 3,000 | `ship_to_naam`, `ship_pata`, `ship_pin`, `cust_ph` | `order_id`, `invoice_no` (12 digits, Aadhaar-shaped), `sku` (PAN-shaped), `delivery_date` |
| `payments` | ~3,200 | `upi_handle`, `card_no`, `acc_no`, `ifsc_code` | `utr_no` (12 digits) |
| `support_tickets` | 400 | `contact_email`, `callback_no`, `agent_naam`; free-text `body` | `ticket_no`, `reply_from` (noreply@) |

Column names are deliberately messy (Hinglish, abbreviations, and some with no hint at all, like `alt_contact` and `callback_no`), so the column dictionary cannot do all the work.

## Generators vs validators

`synth_ids.py` does not import `datatrail.detectors`. Its check-digit code is written separately (Verhoeff from the dihedral-group rules rather than lookup tables), so the generators and Ruchak's validators test each other:

- `tests/eval/test_synth_ids.py` checks both implementations agree on thousands of random inputs, and that every generated valid value passes its detector.
- The seed report samples the database and shows the share of each column the detectors accept. Valid columns should be 100%. A lower number means a bug on one side (this is how Faker's 0-leading postcodes were caught).
- Look-alike columns show the expected false-positive rates, for example about 10% of `order_id` values pass Verhoeff. Column context has to suppress these.
