"""Find repeating cycles, including several connections per cycle.

`beacon.find_rhythm` expects one typical gap. An implant that connects twice
every 300 seconds has two, so it is missed. This module looks for echoes: if a
cycle of length T is real, most connections are followed by another one T
seconds later. That holds for every beat in the cycle, and a skipped or extra
connection only spoils its own echo.

  1. Candidates  Time differences between nearby events pile up at the cycle
                 length, so the biggest piles are the periods worth testing.
  2. Support     For each candidate, what share of events has an echo?
  3. Chance      How many echoes would the traffic density around each expected
                 echo produce anyway? Local density matters: in a burst, almost
                 any period finds a match.
  4. Shortest    A 300 s cycle also echoes at 600 and 900 s. Take the shortest
                 period whose support is close to the best.
"""

from __future__ import annotations

import math
from bisect import bisect_left, bisect_right
from collections.abc import Sequence
from dataclasses import dataclass
from statistics import median

from .stats import log_binomial_tail

MIN_ECHOES = 10  # events that must have had the chance to echo
MIN_REPEATS = 5  # the capture must span this many cycles
MIN_SUPPORT = 0.55  # two beats per cycle give their inner gap 0.50
MAX_LOG10_P = -6.0
MIN_PERIOD = 5.0  # shorter cycles are too close to the 1 s tolerance to mean much
NEIGHBOURS = 15  # later events each event is compared with
CANDIDATES = 40
# A multiple of the cycle has about the same support as the cycle itself. The
# gaps inside a cycle of two or three beats reach at most 2/3 of it.
SHORTEST_SHARE = 0.72


@dataclass(frozen=True, slots=True)
class Cycle:
    period: float  # length of the shortest repeating cycle, in seconds
    support: float  # share of events that have an echo one period later
    log10_p: float  # chance of this under random arrivals, all trials corrected


def find_cycle(times: Sequence[float]) -> Cycle | None:
    """Return the cycle in sorted, burst-merged event times, or None."""
    if len(times) <= MIN_ECHOES:
        return None
    longest = (times[-1] - times[0]) / MIN_REPEATS
    differences = sorted(
        later - time
        for i, time in enumerate(times)
        for later in times[i + 1 : i + 1 + NEIGHBOURS]
        if MIN_PERIOD <= later - time <= longest
    )
    found = [
        cycle for period in _candidates(differences)
        if (cycle := _test(times, period, len(differences))) is not None
    ]
    if not found:
        return None
    best = max(cycle.support for cycle in found)
    return min(
        (c for c in found if c.support >= SHORTEST_SHARE * best),
        key=lambda c: c.period,
    )


def _tolerance(period: float) -> float:
    return max(1.0, 0.02 * period)


def _candidates(differences: Sequence[float]) -> list[float]:
    """Centres of the largest piles of differences, without near-duplicates."""
    piles = []
    for start, low in enumerate(differences):
        end = bisect_right(differences, low + 2 * _tolerance(low))
        if end - start >= 3:
            piles.append((end - start, differences[(start + end - 1) // 2]))
    chosen: list[float] = []
    for _, period in sorted(piles, reverse=True):
        if all(abs(period - other) > _tolerance(other) for other in chosen):
            chosen.append(period)
            if len(chosen) == CANDIDATES:
                break
    return chosen


def _test(times: Sequence[float], period: float, trials: int) -> Cycle | None:
    tolerance = _tolerance(period)
    # Only events early enough for their echo to fall inside the capture count.
    tested = bisect_right(times, times[-1] - period - tolerance)
    if tested < MIN_ECHOES:
        return None
    # Chance that one event placed at random near the target counts as an echo.
    window = min(1.0, 2 * tolerance / period)
    lags, expected = [], 0.0
    for time in times[:tested]:
        target = time + period
        after = bisect_left(times, target)
        nearest = min(times[max(0, after - 1) : after + 1], key=lambda t: abs(t - target))
        if abs(nearest - target) <= tolerance:
            lags.append(nearest - time)
        nearby = (bisect_right(times, target + period / 2)
                  - bisect_left(times, target - period / 2))
        expected += 1 - (1 - window) ** nearby
    support = len(lags) / tested
    if support < MIN_SUPPORT:
        return None
    log_p = log_binomial_tail(len(lags), tested, min(expected / tested, 1.0))
    log10_p = min(0.0, (log_p + math.log(trials)) / math.log(10))
    return Cycle(median(lags), support, log10_p) if log10_p <= MAX_LOG10_P else None
