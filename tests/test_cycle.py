"""Targets for version 2. Remove each xfail marker once its test passes.

Markers are strict: a target that starts passing fails the run until its marker
is removed, so progress cannot go unnoticed.
"""

import random
import time

import pytest

from pulsehunt.beacon import Settings, find_rhythm, is_beacon
from pulsehunt.cycle import find_cycle
from pulsehunt.synthetic import beacon, human, multi_beat, poisson

RUNS = 100
todo = pytest.mark.xfail(reason="find_cycle is not implemented", strict=True)


def detection_rate(make, period):
    """Share of runs where a cycle within 3% of the true period is found."""
    rng, found = random.Random(11), 0
    for _ in range(RUNS):
        cycle = find_cycle(make(rng))
        found += cycle is not None and abs(cycle.period - period) <= 0.03 * period
    return found / RUNS


def false_alarm_rate(make):
    rng = random.Random(12)
    return sum(find_cycle(make(rng)) is not None for _ in range(RUNS)) / RUNS


def test_version_1_misses_a_double_beat():
    times = multi_beat(random.Random(1), 40, 300, (37,))
    assert not is_beacon(find_rhythm(times), Settings())


@todo
def test_clean_double_beat():
    assert detection_rate(lambda r: multi_beat(r, 40, 300, (37,)), 300) >= 0.95


@todo
def test_double_beat_with_skips_and_noise():
    make = lambda r: multi_beat(r, 40, 300, (37,), skip=0.2, extra=0.3)
    assert detection_rate(make, 300) >= 0.90


@todo
def test_three_beats():
    assert detection_rate(lambda r: multi_beat(r, 40, 600, (50, 210)), 600) >= 0.90


@todo
def test_single_beat_reports_the_shortest_cycle():
    """A 60 s beacon also repeats every 120 and 180 s. The answer is 60."""
    assert detection_rate(lambda r: beacon(r, 60, 60), 60) >= 0.95


@pytest.mark.parametrize("make", [
    lambda r: poisson(r, 80, 150),
    lambda r: human(r, 80, 150),
    lambda r: human(r, 400, 30),
], ids=["random", "bursty", "bursty-long"])
def test_benign_timing_is_rarely_flagged(make):
    assert false_alarm_rate(make) <= 0.02


def test_handles_tiny_and_repeated_input():
    for times in ([], [1.0], [1.0, 2.0], [5.0] * 20):
        assert find_cycle(times) is None


def test_fast_enough_for_busy_channels():
    times = poisson(random.Random(3), 5000, 10)
    start = time.perf_counter()
    find_cycle(times)
    assert time.perf_counter() - start < 2.0
