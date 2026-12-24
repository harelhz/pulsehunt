"""Find repeating cycles, including several connections per cycle.

`beacon.find_rhythm` expects one typical gap. An implant that connects twice
every 300 seconds has two, so it is missed. This module looks for the cycle.

NOT IMPLEMENTED YET. See docs/v2-design.md. It is not used by `beacon.detect`.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Cycle:
    period: float  # length of the shortest repeating cycle, in seconds
    support: float  # share of the evidence that agrees with it, from 0 to 1
    log10_p: float  # chance of this under random arrivals, all trials corrected


def find_cycle(times: Sequence[float]) -> Cycle | None:
    """Return the cycle in sorted, burst-merged event times, or None.

    None means "no convincing cycle", so all thresholds belong in here.
    """
    return None
