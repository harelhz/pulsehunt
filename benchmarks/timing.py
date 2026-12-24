"""Measure detection and false-positive rates on synthetic timing data.

Compares the detector with a common simple rule: flag a channel when the
coefficient of variation (standard deviation / mean) of its gaps is low.
The rule's threshold is calibrated on separate benign data to a 0.1%
false-positive rate, so the comparison is fair.
"""

import os
import random
from concurrent.futures import ProcessPoolExecutor
from statistics import mean, pstdev

from pulsehunt.beacon import Settings, find_timing, merge_bursts
from pulsehunt.capture import TCP
from pulsehunt.synthetic import beacon, human, multi_beat, poisson

RUNS, EVENTS = 1000, 40
SETTINGS = Settings()


def pulsehunt(times):
    events = merge_bursts(times, SETTINGS.burst_gap)
    return any(find_timing(events, TCP, SETTINGS))


def variation(times):
    events = merge_bursts(times, SETTINGS.burst_gap)
    gaps = [b - a for a, b in zip(events, events[1:])]
    return pstdev(gaps) / mean(gaps)


def random_arrivals(r):
    return poisson(r, EVENTS, 120)


def bursty_browsing(r):
    return human(r, EVENTS, 120)


def with_outage(r):  # laptop asleep for eight hours in the middle
    times = beacon(r, EVENTS, 60, 0.2)
    return [t + 8 * 3600 * (i >= EVENTS // 2) for i, t in enumerate(times)]


def double_beat(r):
    return multi_beat(r, EVENTS // 2, 300, (37,), skip=0.1, extra=0.1)


def series(make, seed):
    rng = random.Random(seed)
    if isinstance(make, tuple):
        return [beacon(rng, EVENTS, 60, *make) for _ in range(RUNS)]
    return [make(rng) for _ in range(RUNS)]


def measure(job):
    """Return how many runs the detector flags, and the CV of every run."""
    make, seed = job
    data = series(make, seed)
    return sum(map(pulsehunt, data)), [variation(t) for t in data]


def main():
    rows = [("Benign: random arrivals", random_arrivals),
            ("Benign: bursty browsing", bursty_browsing)]
    rows += [(f"Beacon: {jitter:.0%} jitter, {loss:.0%} missed", (jitter, loss))
             for loss in (0.0, 0.1, 0.2) for jitter in (0.0, 0.2, 0.5, 0.8)]
    rows.append(("Beacon: 20% jitter, one 8-hour outage", with_outage))
    rows.append(("Beacon: two connections per 300 s cycle", double_beat))

    calibration = sorted(variation(t) for i, make in enumerate(
        (random_arrivals, bursty_browsing)) for t in series(make, 1000 + i))
    cutoff = calibration[len(calibration) // 1000]  # 0.1% false positives

    jobs = [(make, 2000 + i) for i, (_, make) in enumerate(rows)]
    with ProcessPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        results = list(pool.map(measure, jobs))
    print(f"{RUNS} runs per row, {EVENTS} connections each, CV cutoff {cutoff:.2f}\n")
    print("| Traffic | Pulsehunt flags | CV rule flags |\n|---|---:|---:|")
    for (name, _), (ours, values) in zip(rows, results):
        rule = sum(v <= cutoff for v in values)
        print(f"| {name} | {ours / RUNS:.1%} | {rule / RUNS:.1%} |")


if __name__ == "__main__":
    main()
