# Evaluation

Owner: **Parthiv**.

- `seed.py` (Week 0): builds a synthetic "demo fintech app" PostgreSQL database with Faker `en_IN`, valid Aadhaar/PAN/GSTIN numbers, and hard negatives (12-digit order IDs, invoice numbers, SKUs).
- `ground_truth.json`: which column holds which `Element`. This is the answer key for every benchmark.
- `apps.md`: the 10 open-source Express + Prisma apps used as ground truth.
- Generated output goes to `eval/out/`, which is gitignored.

Synthetic data only. Never commit real personal data.
