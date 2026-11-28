"""Column-level confidence: many sampled values plus the column name.

For each element, the score is the average over the column's non-empty sampled
values of the per-value confidence from `datatrail.detectors.CONFIDENCE` (0 for
values that don't match). In effect:

    confidence ~ per-value confidence x pass rate

This is what separates a real Aadhaar column from an order-ID column. About 10%
of random 12-digit numbers pass Verhoeff, so an order-ID column scores about 0.1
of a real one. A column whose name points at an element never scores below
NAME_ONLY_CONFIDENCE, so hashed or encrypted columns named `aadhaar_no` still
show up.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass

from datatrail.common.elements import Element
from datatrail.detectors import CONFIDENCE, NAME_ONLY_CONFIDENCE, match_value, name_hints

DEFAULT_MIN_CONFIDENCE = 0.3


@dataclass(frozen=True)
class ColumnScore:
    element: Element
    confidence: float
    examined: int  # non-empty sampled values
    matches: int  # how many of those the element's detector accepted
    detector: str | None  # most frequent detector; None when only the name matched
    name_hint: bool


def score_column(
    column_name: str,
    values: list[str | None],
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
) -> list[ColumnScore]:
    """Elements this column likely holds, highest confidence first."""
    hints = set(name_hints(column_name))
    present = [v for v in values if v is not None and v.strip()]
    examined = len(present)

    total: dict[Element, float] = defaultdict(float)
    matches: Counter[Element] = Counter()
    detectors: dict[Element, Counter[str]] = defaultdict(Counter)
    for value in present:
        for m in match_value(value):
            total[m.element] += CONFIDENCE[(m.strength, m.element in hints)]
            matches[m.element] += 1
            detectors[m.element][m.detector] += 1

    scores = []
    for element in matches.keys() | hints:
        confidence = total[element] / examined if examined else 0.0
        hinted = element in hints
        if hinted:
            confidence = max(confidence, NAME_ONLY_CONFIDENCE)
        if confidence < min_confidence:
            continue
        top = detectors[element].most_common(1)
        scores.append(
            ColumnScore(
                element=element,
                confidence=round(confidence, 4),
                examined=examined,
                matches=matches[element],
                detector=top[0][0] if top else None,
                name_hint=hinted,
            )
        )
    return sorted(scores, key=lambda s: (-s.confidence, s.element.value))
