"""(evidencekit) The arithmetic every judgement needs (design decision 97): the Wilson interval and the day-block
bootstrap."""

import random

import pytest

from tvgw import evidencekit as ek


@pytest.mark.parametrize(("k", "n"), [(0, 1), (0, 40), (1, 3), (23, 24), (40, 40), (17, 1000), (500, 1000)])
def test_the_wilson_interval_holds_the_share_and_stays_in_zero_to_one(k, n):
    lo, hi = ek.wilson(k, n)
    assert 0 <= lo <= k / n <= hi <= 1 and lo < hi
    lo99, hi99 = ek.wilson(k, n, conf=0.99)
    assert lo99 <= lo and hi99 >= hi and hi99 - lo99 > hi - lo  # a surer interval is wider


def test_the_wilson_interval_of_known_shares():
    assert ek.wilson(23, 24)[0] == pytest.approx(0.7976, abs=1e-4)  # L2-15's 95.8%
    assert ek.wilson(35, 35)[0] >= 0.90 > ek.wilson(34, 34)[0]  # no miss in 35 asserts 90%
    assert ek.wilson(0, 0) == (0.0, 1.0)


def by_day(seed: int = 1, days: int = 30) -> dict[str, list[float]]:
    rng = random.Random(seed)
    return {f"d{d}": [float(rng.random() < 0.2) for _ in range(rng.randint(1, 24))] for d in range(days)}


def test_the_day_block_bootstrap_is_reproducible_for_a_seed_and_holds_the_share():
    data = by_day()
    share = sum(map(sum, data.values())) / sum(map(len, data.values()))
    lo, hi = ek.day_block_bootstrap(data)
    assert lo < share < hi and ek.day_block_bootstrap(data) == (lo, hi)
    assert ek.day_block_bootstrap(data, seed=1) != (lo, hi)
    assert ek.day_block_bootstrap(data, draws=4000, conf=0.99) != (lo, hi)


def test_a_stat_of_the_resampled_values_draws_the_same_days_as_the_mean():
    data = by_day()
    mean = ek.day_block_bootstrap(data, lambda xs: sum(xs) / len(xs), draws=500)
    assert mean == pytest.approx(ek.day_block_bootstrap(data, draws=500))
    assert ek.day_block_bootstrap(data, max, draws=50) == (1.0, 1.0)
    assert ek.day_block_bootstrap({"d": []}, draws=10) == (0.0, 0.0)


def test_the_day_block_bootstrap_needs_a_day():
    with pytest.raises(ValueError, match="no day"):
        ek.day_block_bootstrap({})


def test_resampling_whole_days_widens_the_interval_of_values_that_cluster_by_day():
    """Trials an hour apart share a day: 30 days that are all bad or all good are 30 units, not 720."""
    clustered = {f"d{d}": [float(d % 5 == 0)] * 24 for d in range(30)}
    lo, hi = ek.day_block_bootstrap(clustered)
    flat_lo, flat_hi = ek.wilson(6 * 24, 30 * 24)
    assert hi - lo > 2 * (flat_hi - flat_lo)
