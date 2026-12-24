"""Find machine-like timing in a series of connection start times.

An implant sleeps, checks in and sleeps again, usually adding random jitter.
Most gaps between check-ins therefore land in one narrow band [T, rT], where
r depends on the jitter. The detector scans for the band holding the most gaps
and asks two separate questions:

  coverage   what share of all gaps falls inside the band? (effect size)
  p-value    how surprising is that count if connections arrived at random,
             i.e. with exponentially distributed gaps? (significance)

The p-value is a binomial tail, Bonferroni-corrected for every band tried.
Real people are burstier than the random model, so significance alone would
raise false alarms. An alert needs both tests to pass.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from statistics import median

from .capture import UDP
from .cycle import Cycle, find_cycle
from .flows import IDLE_TIMEOUT, Channel, Flow, clients_per_service, group_conversations
from .stats import log_binomial_tail

# Upper/lower edge of the band. Jitter j needs a ratio of 1 / (1 - j), so 2.0
# corresponds to 50% sleep jitter and 5.0 to 80%.
BAND_RATIOS = (1.05, 1.12, 1.25, 1.45, 2.0, 3.0, 5.0)


@dataclass(frozen=True, slots=True)
class Settings:
    min_events: int = 10
    min_coverage: float = 0.70
    max_p_value: float = 1e-4
    burst_gap: float = 2.0  # connections closer than this count as one event


@dataclass(frozen=True, slots=True)
class Rhythm:
    period: float  # median gap inside the band, in seconds
    low: float
    high: float
    hits: int
    gaps: int
    log10_p: float

    @property
    def coverage(self) -> float:
        return self.hits / self.gaps


@dataclass(frozen=True, slots=True)
class Alert:
    channel: Channel
    rhythm: Rhythm | None  # one steady gap
    cycle: Cycle | None  # a repeating pattern; at least one of the two is set
    events: int
    first: float
    last: float
    size_consistency: float  # share of connections sending a near-median size
    typical_sent: float
    clients: int  # hosts in the capture that use the same service

    @property
    def log10_p(self) -> float:
        """The stronger of the two pieces of timing evidence."""
        return min(found.log10_p for found in (self.rhythm, self.cycle) if found)


def merge_bursts(times: Iterable[float], burst_gap: float) -> list[float]:
    """Collapse connections opened in quick succession into one event."""
    events: list[float] = []
    previous = -math.inf
    for time in sorted(times):
        if time - previous > burst_gap:
            events.append(time)
        previous = time
    return events


def find_rhythm(
    times: Sequence[float], settings: Settings = Settings(), floor: float = 0.0
) -> Rhythm | None:
    """Return the most surprising band among those with enough coverage.

    `floor` is the shortest gap our own processing lets through. Random traffic
    then has gaps of floor plus an exponential, which looks far more regular
    than a plain exponential, so the null model has to include it.
    """
    gaps = sorted(b - a for a, b in zip(times, times[1:]) if b > a)
    if len(gaps) < 3:
        return None
    count, mean = len(gaps), sum(gaps) / len(gaps) - floor
    if gaps[0] < floor or mean <= 0:
        raise ValueError("gaps must be longer than the floor")
    trials = count * len(BAND_RATIOS)
    best: Rhythm | None = None
    for ratio in BAND_RATIOS:
        end = 0
        for start, low in enumerate(gaps):
            high = low * ratio
            while end < count and gaps[end] <= high:
                end += 1
            hits = end - start
            if hits < 3 or hits / count < settings.min_coverage:
                continue
            chance = math.exp((floor - low) / mean) - math.exp((floor - high) / mean)
            # The band is anchored on one gap, so that gap is not evidence.
            log_p = log_binomial_tail(hits - 1, count - 1, chance)
            log10_p = min(0.0, (log_p + math.log(trials)) / math.log(10))
            if best is None or log10_p < best.log10_p:
                period = median(gaps[start:end])
                best = Rhythm(period, low, gaps[end - 1], hits, count, log10_p)
    return best


def is_beacon(rhythm: Rhythm | None, settings: Settings) -> bool:
    return (
        rhythm is not None
        and rhythm.gaps + 1 >= settings.min_events
        and rhythm.coverage >= settings.min_coverage
        and rhythm.log10_p <= math.log10(settings.max_p_value)
    )


def find_timing(
    events: Sequence[float], proto: int, settings: Settings = Settings()
) -> tuple[Rhythm | None, Cycle | None]:
    """Return the convincing timing evidence in burst-merged events, if any."""
    if len(events) < settings.min_events:
        return None, None
    floor = settings.burst_gap
    if proto == UDP and min(b - a for a, b in zip(events, events[1:])) > IDLE_TIMEOUT[UDP]:
        # UDP has no handshake, so silence is what separates its connections.
        floor = IDLE_TIMEOUT[UDP]
    rhythm = find_rhythm(events, settings, floor)
    return rhythm if is_beacon(rhythm, settings) else None, find_cycle(events)


def detect(flows: Sequence[Flow], settings: Settings = Settings()) -> list[Alert]:
    """Return beaconing channels, strongest timing evidence first."""
    clients = clients_per_service(flows)
    alerts = []
    for conversation in group_conversations(flows):
        events = merge_bursts((f.start for f in conversation.flows), settings.burst_gap)
        channel = conversation.channel
        rhythm, cycle = find_timing(events, channel.proto, settings)
        if rhythm is None and cycle is None:
            continue
        sizes = [f.sent for f in conversation.flows]
        typical = median(sizes)
        near = sum(abs(size - typical) <= max(16, 0.1 * typical) for size in sizes)
        alerts.append(Alert(
            channel, rhythm, cycle, len(events), events[0], events[-1],
            near / len(sizes), typical,
            clients[channel.dst, channel.dport, channel.proto],
        ))
    return sorted(alerts, key=lambda a: a.log10_p)
