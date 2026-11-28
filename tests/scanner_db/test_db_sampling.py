import pytest

from datatrail.scanner.db.sampling import (
    SampleMethod,
    SamplePlan,
    fallback_plan,
    miss_probability,
    plan_sample,
)


def test_no_statistics_reads_first_rows():
    assert plan_sample(None, 500).method is SampleMethod.FIRST_ROWS


@pytest.mark.parametrize("rows", [0, 1, 499, 5_000])
def test_small_tables_use_exact_random_sampling(rows):
    assert plan_sample(rows, 500) == SamplePlan(SampleMethod.RANDOM)


def test_large_tables_use_tablesample_with_oversampling():
    plan = plan_sample(1_000_000, 500)
    assert plan.method is SampleMethod.SYSTEM
    assert plan.percent == pytest.approx(0.15)  # 3 x 500 / 1,000,000 x 100


@pytest.mark.parametrize("rows", [5_001, 20_000, 10**6, 10**9])
@pytest.mark.parametrize("n", [1, 500, 2_000])
def test_tablesample_percent_is_between_0_and_100(rows, n):
    plan = plan_sample(rows, n)
    if plan.method is SampleMethod.SYSTEM:
        assert 0.0 < plan.percent <= 100.0


def test_fallback_goes_system_then_bernoulli():
    system = plan_sample(1_000_000, 500)
    assert fallback_plan(system, got=500, wanted=500) is None
    assert fallback_plan(system, got=420, wanted=500) == SamplePlan(
        SampleMethod.BERNOULLI, system.percent
    )


def test_bernoulli_falls_back_to_first_rows_only_when_badly_short():
    bernoulli = SamplePlan(SampleMethod.BERNOULLI, 0.15)
    assert fallback_plan(bernoulli, got=300, wanted=500) is None  # random enough, keep it
    assert fallback_plan(bernoulli, got=0, wanted=500) == SamplePlan(SampleMethod.FIRST_ROWS)


@pytest.mark.parametrize("method", [SampleMethod.RANDOM, SampleMethod.FIRST_ROWS])
def test_no_fallback_from_exact_methods(method):
    assert fallback_plan(SamplePlan(method), got=0, wanted=500) is None


def test_sample_size_must_be_positive():
    with pytest.raises(ValueError):
        plan_sample(100, 0)


def test_miss_probability_matches_the_roadmap_figure():
    # 1% PII rows, 500 samples: about 0.66% chance of missing the column entirely.
    assert miss_probability(0.01, 500) == pytest.approx(0.00657, abs=1e-4)
    assert miss_probability(0.0, 500) == 1.0
    assert miss_probability(1.0, 1) == 0.0


@pytest.mark.parametrize("p", [-0.1, 1.1])
def test_miss_probability_rejects_bad_fraction(p):
    with pytest.raises(ValueError):
        miss_probability(p, 10)
