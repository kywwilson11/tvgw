"""(evidencekit) The arithmetic a judgement needs: how far a share can be trusted (design decision 97).

A share read from a few readings says little on its own, so it is stated with its Wilson interval
(`wilson`), and a rate read from trials that overlap in time with an interval that resamples whole days
(`day_block_bootstrap`).

Pure functions, the standard library only, and no import from tvgw, so any module may use them.
"""

from __future__ import annotations

import math
import random
from collections.abc import Callable, Mapping, Sequence
from statistics import NormalDist

CONF = 0.95  # the confidence every bound and interval is stated at


def wilson(k: int, n: int, conf: float = CONF) -> tuple[float, float]:
    """The Wilson score interval of the share k of n, two-sided at `conf`. Nothing seen (n = 0) rules
    nothing out: (0, 1)."""
    if n <= 0:
        return 0.0, 1.0
    z = NormalDist().inv_cdf(0.5 + conf / 2)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    # min and max with p: rounding at a share of 0 or 1 must not leave the share outside its interval
    return max(0.0, min(p, (c - h) / d)), min(1.0, max(p, (c + h) / d))


def day_block_bootstrap(
    by_day: Mapping[str, Sequence[float]],
    stat: Callable[[list[float]], float] | None = None,
    draws: int = 2000,
    seed: int = 0,
    conf: float = CONF,
) -> tuple[float, float]:
    """The percentile interval, at `conf`, of `stat` over the values of `by_day`, resampled a whole day at a
    time: values that share a day share its viewer, its outages and its hours, so the day is the unit that
    is independent. `stat` takes the resampled values; None is their mean, read from each day's sum and
    count so that a draw costs a step a day. The same seed gives the same interval. `by_day` must hold at
    least one day."""
    if not by_day:
        raise ValueError("day_block_bootstrap: no day to resample")
    rng = random.Random(seed)
    days = list(by_day.values())
    if stat is None:
        sums = [(sum(day), len(day)) for day in days]

        def draw() -> float:
            picked = rng.choices(sums, k=len(sums))
            n = sum(k for _, k in picked)
            return sum(x for x, _ in picked) / n if n else 0.0
    else:

        def draw() -> float:
            return stat([x for day in rng.choices(days, k=len(days)) for x in day])

    found = sorted(draw() for _ in range(draws))
    tail = (1 - conf) / 2
    return found[round(draws * tail)], found[round(draws * (1 - tail)) - 1]
