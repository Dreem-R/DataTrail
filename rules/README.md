# Rule pack

Owner: **Dhanvant** (engine) with input from everyone on rule content.

- One YAML file per rule, e.g. `sec-log-pii.yaml`. See ROADMAP.md section 4 for the rule list and file shape.
- Every rule cites its source (`cite: "DPDP Act 2023 s.8(5); Schedule item 1"`).
- Values the Act leaves "as may be prescribed" go in `params.yaml`, filled from the DPDP Rules 2025 with a citation. Never hard-code them.
