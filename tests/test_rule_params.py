"""rules/params.yaml: every prescribed value must cite the rule it comes from."""

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

PARAMS = yaml.safe_load(
    (Path(__file__).resolve().parents[1] / "rules" / "params.yaml").read_text(encoding="utf-8")
)
ITEMS = sorted(PARAMS["parameters"].items())
UNITS = {None, "hours", "days", "months", "years", "count"}


def test_sources_name_the_gazette_notification():
    assert PARAMS["sources"]["rules"]["notification"] == "G.S.R. 846(E)"


@pytest.mark.parametrize(("name", "param"), ITEMS, ids=[n for n, _ in ITEMS])
def test_every_parameter_is_cited_and_explained(name, param):
    assert param["cite"], f"{name} has no rule citation"
    assert param["act"], f"{name} has no Act section"
    assert param["note"], f"{name} has no note"
    assert param["unit"] in UNITS


@pytest.mark.parametrize(("name", "param"), ITEMS, ids=[n for n, _ in ITEMS])
def test_numeric_values_have_units(name, param):
    if param["value"] is not None:
        assert isinstance(param["value"], int) and param["value"] > 0
        assert param["unit"] is not None


def test_key_deadlines():
    p = PARAMS["parameters"]
    assert (
        p["breach_detailed_report_to_board"]["value"],
        p["breach_detailed_report_to_board"]["unit"],
    ) == (72, "hours")
    assert (p["grievance_response"]["value"], p["grievance_response"]["unit"]) == (90, "days")
    assert (
        p["min_retention_processing_logs"]["value"],
        p["min_retention_processing_logs"]["unit"],
    ) == (1, "years")
