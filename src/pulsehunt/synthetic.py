"""Synthetic timing models and a minimal pcap writer, for tests and benchmarks."""

from __future__ import annotations

import ipaddress
import random
import struct
from collections.abc import Iterable
from typing import BinaryIO

from .capture import ACK, FIN, SYN


def beacon(rng: random.Random, n: int, period: float, jitter: float = 0.0,
           loss: float = 0.0, start: float = 0.0) -> list[float]:
    """Sleep-based implant: each sleep is uniform in [period*(1-jitter), period]."""
    times, now = [], start
    while len(times) < n:
        if rng.random() >= loss:
            times.append(now)
        now += period * (1 - jitter * rng.random()) + rng.uniform(0, 0.2)
    return times


def multi_beat(rng: random.Random, cycles: int, period: float,
               offsets: tuple[float, ...], wobble: float = 3.0,
               skip: float = 0.0, extra: float = 0.0) -> list[float]:
    """Timer-based implant that connects several times per cycle.

    Cycles start on a fixed grid. Each later beat follows at its offset, give or
    take `wobble` seconds, and is skipped with probability `skip`. With
    probability `extra`, a cycle also has one connection at a random moment.
    """
    times = []
    for cycle in range(cycles):
        start = cycle * period + rng.uniform(0, 0.5)
        times.append(start)
        times += [start + offset + rng.uniform(-wobble, wobble)
                  for offset in offsets if rng.random() >= skip]
        if rng.random() < extra:
            times.append(start + rng.uniform(0, period))
    return sorted(times)


def poisson(rng: random.Random, n: int, mean_gap: float) -> list[float]:
    """Independent random arrivals: the detector's own null model."""
    return _accumulate(rng.expovariate(1 / mean_gap) for _ in range(n))


def human(rng: random.Random, n: int, mean_gap: float) -> list[float]:
    """Bursty browsing: heavy-tailed gaps, which violate the null model."""
    return _accumulate(mean_gap * rng.lognormvariate(-0.72, 1.2) for _ in range(n))


def _accumulate(gaps: Iterable[float]) -> list[float]:
    times, now = [], 0.0
    for gap in gaps:
        now += gap
        times.append(now)
    return times


def tcp_connection(time: float, src: str, dst: str, sport: int, dport: int,
                   sent: int, received: int, seq: int) -> list[tuple[float, bytes]]:
    """Ethernet frames for one short request/response connection."""
    def frame(offset, outbound, flags, size=0):
        a, b = (src, dst) if outbound else (dst, src)
        p, q = (sport, dport) if outbound else (dport, sport)
        number = seq if outbound else 1
        tcp = struct.pack("!HHIIBBHHH", p, q, number, 0, 0x50, flags, 64240, 0, 0)
        ip = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 40 + size, 0, 0, 64, 6, 0,
            ipaddress.ip_address(a).packed, ipaddress.ip_address(b).packed,
        )
        return time + offset, bytes(12) + b"\x08\x00" + ip + tcp + bytes(size)

    return [
        frame(0.00, True, SYN), frame(0.01, False, SYN | ACK),
        frame(0.02, True, ACK, sent), frame(0.03, False, ACK, received),
        frame(0.04, True, FIN | ACK), frame(0.05, False, FIN | ACK),
    ]


def write_pcap(stream: BinaryIO, frames: Iterable[tuple[float, bytes]]) -> None:
    stream.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for time, data in sorted(frames):
        micros = round(time * 1e6)
        stream.write(struct.pack("<IIII", *divmod(micros, 10**6), len(data), len(data)))
        stream.write(data)
