"""Write demo.pcap: one jittered beacon hidden among ordinary browsing."""

import random
import sys

from pulsehunt.synthetic import beacon, human, tcp_connection, write_pcap

rng = random.Random(7)
START = 1_767_225_600  # 2026-01-01 00:00:00 UTC
frames = []


def add(times, src, dst, size):
    for time in times:
        frames.extend(tcp_connection(
            START + time, src, dst, rng.randrange(32768, 61000), 443,
            size(), rng.randrange(200, 1400), rng.getrandbits(32),
        ))


# Addresses are from the ranges reserved for documentation.
for host in range(10, 20):
    for site in range(1, 9):
        add(human(rng, 40, 180), f"10.0.0.{host}", f"198.51.100.{site}",
            lambda: rng.randrange(200, 1400))
add(beacon(rng, 90, 60, jitter=0.3, loss=0.05, start=300), "10.0.0.14", "203.0.113.66",
    lambda: 212 + rng.randrange(8))

path = sys.argv[1] if len(sys.argv) > 1 else "demo.pcap"
with open(path, "wb") as stream:
    write_pcap(stream, frames)
print(f"wrote {len(frames)} packets to {path}")
