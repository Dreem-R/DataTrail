"""The committed answer key must match the schema the seed script builds."""

import json
from pathlib import Path

import fintech_schema as fs

from datatrail.common.elements import Element

GROUND_TRUTH = Path(__file__).resolve().parents[2] / "eval" / "ground_truth.json"


def test_committed_ground_truth_is_current():
    committed = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    assert committed == fs.ground_truth(), (
        "eval/ground_truth.json is stale: run `python eval/seed.py --write-ground-truth`"
    )


def test_labels_use_contract_element_names():
    valid = {e.value for e in Element}
    for t in fs.TABLES:
        for c in t.columns:
            assert set(c.elements) <= valid, (t.name, c.name)
            assert set(c.look_alike_of) <= valid, (t.name, c.name)


def test_labels_are_consistent():
    for t in fs.TABLES:
        names = [c.name for c in t.columns]
        assert len(names) == len(set(names)), t.name
        assert names[0] == "id"
        for c in t.columns:
            assert not (c.elements and c.look_alike_of), (t.name, c.name)
            if c.free_text:
                assert c.elements, (t.name, c.name)


def test_every_mvp_element_with_a_value_pattern_appears():
    labelled = {e for t in fs.TABLES for c in t.columns if c.kind == "pii" for e in c.elements}
    assert labelled == {e.value for e in Element}


def test_ddl_creates_the_five_tables():
    statements = fs.ddl()
    assert [s.split()[2] for s in statements] == [
        "users",
        "kyc_docs",
        "orders",
        "payments",
        "support_tickets",
    ]
