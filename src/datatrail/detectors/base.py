"""Detector registry and the types every detector returns.

A detector is a function `(value: str) -> Strength | None`, registered with
`@detector(Element.X)`. It returns how strongly the value looks like that element,
or None if it doesn't match at all. New detectors only need the decorator. No
other code changes.
"""

from collections.abc import Callable
from dataclasses import dataclass
from enum import IntEnum

from datatrail.common.elements import Element


class Strength(IntEnum):
    """How much a single value proves on its own. Higher is stronger."""

    WEAK = 1  # Loose shape that many non-PII values share (any 6 digits, any date).
    MEDIUM = 2  # Strict structure but no checksum (PAN, IFSC, email, +91 mobile).
    STRONG = 3  # Structure plus a passing check digit (Aadhaar, card, GSTIN).


@dataclass(frozen=True)
class ValueMatch:
    element: Element
    detector: str
    strength: Strength


DetectorFn = Callable[[str], Strength | None]


@dataclass(frozen=True)
class RegisteredDetector:
    element: Element
    name: str
    fn: DetectorFn


REGISTRY: list[RegisteredDetector] = []


def detector(element: Element, name: str | None = None) -> Callable[[DetectorFn], DetectorFn]:
    """Register a function as the detector for `element`."""

    def wrap(fn: DetectorFn) -> DetectorFn:
        REGISTRY.append(RegisteredDetector(element, name or fn.__name__, fn))
        return fn

    return wrap


def compact(value: str, separators: str = " -") -> str:
    """Strip whitespace and separators: '2345 6789-0124' -> '234567890124'."""
    value = value.strip()
    for sep in separators:
        value = value.replace(sep, "")
    return value
