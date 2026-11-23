"""Personal-data detectors and checksum validators.

Owner: Ruchak (Detection & data stores)

    >>> from datatrail.detectors import classify
    >>> classify("2345 6789 0124", column_name="aadhaar_no")[0].element
    <Element.AADHAAR: 'AADHAAR'>

`classify` checks one value against every registered detector, then uses the
column name as context. Column-level scoring over many sampled rows belongs to
the database scanner (ROADMAP week 6).
"""

from dataclasses import dataclass

from datatrail.common.elements import Element

# Importing these modules registers their detectors.
from datatrail.detectors import financial, generic, india  # noqa: F401
from datatrail.detectors.base import REGISTRY, Strength, ValueMatch
from datatrail.detectors.names import name_hints

# Confidence for a single value: by detector strength, and by whether the
# column name points at the same element. Kept as a plain table so the numbers
# can be defended in a viva and tuned by the W16-18 ablation.
CONFIDENCE: dict[tuple[Strength, bool], float] = {
    (Strength.STRONG, True): 0.98,
    (Strength.STRONG, False): 0.85,
    (Strength.MEDIUM, True): 0.92,
    (Strength.MEDIUM, False): 0.65,
    (Strength.WEAK, True): 0.75,
    (Strength.WEAK, False): 0.15,
}
NAME_ONLY_CONFIDENCE = 0.5


@dataclass(frozen=True)
class Classification:
    element: Element
    confidence: float
    detector: str | None  # None when only the column name matched
    strength: Strength | None
    name_hint: bool


def match_value(value: str) -> list[ValueMatch]:
    """Every detector that accepts `value`, strongest first."""
    matches = []
    for d in REGISTRY:
        strength = d.fn(value)
        if strength is not None:
            matches.append(ValueMatch(d.element, d.name, strength))
    return sorted(matches, key=lambda m: m.strength, reverse=True)


def classify(value: str | None = None, column_name: str | None = None) -> list[Classification]:
    """Combine value detectors and the column name into ranked guesses.

    Either argument may be omitted. With only a column name, each hinted
    element gets NAME_ONLY_CONFIDENCE.
    """
    hints = set(name_hints(column_name)) if column_name else set()
    results: dict[Element, Classification] = {}

    for m in match_value(value) if value else []:
        hinted = m.element in hints
        c = Classification(
            m.element, CONFIDENCE[(m.strength, hinted)], m.detector, m.strength, hinted
        )
        if m.element not in results or c.confidence > results[m.element].confidence:
            results[m.element] = c

    for element in hints - results.keys():
        results[element] = Classification(element, NAME_ONLY_CONFIDENCE, None, None, True)

    return sorted(results.values(), key=lambda c: c.confidence, reverse=True)


__all__ = [
    "CONFIDENCE",
    "Classification",
    "Strength",
    "ValueMatch",
    "classify",
    "match_value",
    "name_hints",
]
