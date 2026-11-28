"""Choosing how to sample a table without loading the production database.

If a fraction p of a column's rows hold personal data, n random samples miss
all of them with probability (1 - p)^n. With p = 0.01 and n = 500 that is about
0.66%, so a few hundred rows per table are enough. A full scan is not needed.
"""

import math
from dataclasses import dataclass
from enum import StrEnum

DEFAULT_SAMPLE_SIZE = 500

# Tables up to this many times the sample size are small enough to pick rows at
# random with ORDER BY random(), which reads the whole table.
SMALL_TABLE_FACTOR = 10

# TABLESAMPLE SYSTEM picks whole pages, so it often returns fewer rows than the
# percentage suggests. Ask for this many times more, then LIMIT.
OVERSAMPLE = 3


class SampleMethod(StrEnum):
    RANDOM = "random"  # ORDER BY random() LIMIT n: exact, but reads the whole table
    SYSTEM = "tablesample_system"  # page-level sampling: fast, slightly clustered
    BERNOULLI = "tablesample_bernoulli"  # row-level sampling: fallback when SYSTEM returns too few
    FIRST_ROWS = "first_rows"  # LIMIT n: no statistics; cheap but biased to early rows


@dataclass(frozen=True)
class SamplePlan:
    method: SampleMethod
    percent: float | None = None  # only for TABLESAMPLE methods


def plan_sample(estimated_rows: int | None, n: int = DEFAULT_SAMPLE_SIZE) -> SamplePlan:
    """Pick the cheapest method that still gives roughly random rows."""
    if n <= 0:
        raise ValueError("sample size must be positive")
    if estimated_rows is None:
        return SamplePlan(SampleMethod.FIRST_ROWS)
    if estimated_rows <= n * SMALL_TABLE_FACTOR:
        return SamplePlan(SampleMethod.RANDOM)
    percent = min(100.0, 100.0 * n * OVERSAMPLE / estimated_rows)
    # No rounding: for huge tables the percentage can be tiny (3e-7 for 1 row of 1e9),
    # and rounding it to 0 would make TABLESAMPLE return nothing.
    return SamplePlan(SampleMethod.SYSTEM, percent)


def fallback_plan(plan: SamplePlan, got: int, wanted: int) -> SamplePlan | None:
    """The next method to try after `plan` returned `got` of `wanted` rows, or None to stop.

    SYSTEM -> BERNOULLI whenever rows are short. BERNOULLI -> FIRST_ROWS only when
    it returned under half, which happens when statistics are stale and the
    table is far smaller than estimated. FIRST_ROWS is biased but cheap, and
    still better than an empty sample. A full-table ORDER BY random() is never
    used as a fallback, because on a large table it would load production.
    """
    if got >= wanted:
        return None
    if plan.method is SampleMethod.SYSTEM:
        return SamplePlan(SampleMethod.BERNOULLI, plan.percent)
    if plan.method is SampleMethod.BERNOULLI and got < wanted / 2:
        return SamplePlan(SampleMethod.FIRST_ROWS)
    return None


def miss_probability(p: float, n: int) -> float:
    """Chance that n random rows contain none of a fraction p of PII rows: (1 - p)^n."""
    if not 0.0 <= p <= 1.0:
        raise ValueError("p must be between 0 and 1")
    return math.pow(1.0 - p, n)
