"""Score Pulsehunt on an unpacked CTU-13 pcap (scenario 13 or 6).

Usage: ctu13.py SCENARIO CLASSIC_PCAP [OUTPUT_JSON]

The rules are in docs/ctu13-protocol.md and docs/ctu6-protocol.md. Packets are divided among processes by address pair,
so every channel is analysed whole and results match a single-process run.
"""

import json
import mmap
import os
import struct
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from ipaddress import ip_address
from statistics import mean, pstdev

from pulsehunt.beacon import Settings, detect, find_timing, merge_bursts
from pulsehunt.capture import decode
from pulsehunt.cli import to_dict
from pulsehunt.flows import build_flows, group_conversations

WORKERS = min(10, max(1, (os.cpu_count() or 2) - 4))
SETTINGS, CV_CUTOFF = Settings(), 0.64
# Scenario: main C2 channel and window length in seconds
SCENARIOS = {
    "13": ("147.32.84.165 -> 173.192.170.88:80/tcp", 7200),
    "6": ("147.32.84.165 -> 91.212.135.158:5678/tcp", 1800),
}
ROLES = {"147.32.84.165": "infected"}
ROLES |= dict.fromkeys(("147.32.84.170", "147.32.84.134", "147.32.84.164"), "normal")
ROLES |= dict.fromkeys(("147.32.87.36", "147.32.80.9", "147.32.87.11"), "normal (less reliable)")


def part_of(a, b):
    return ((a ^ b) * 2654435761 >> 12) % WORKERS


def packets(path, part, stats):
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if data[:4] != b"\xd4\xc3\xb2\xa1":
            raise SystemExit("expected a little-endian microsecond pcap")
        linktype = struct.unpack_from("<I", data, 20)[0]
        if linktype != 1:
            raise SystemExit(f"expected Ethernet, found link type {linktype}")
        record, addresses = struct.Struct("<III").unpack_from, struct.Struct("!II").unpack_from
        pos, end, count = 24, len(data), 0
        while pos + 16 <= end:
            seconds, micros, size = record(data, pos)
            start = pos + 16
            pos = start + size
            if pos > end:
                break
            count += 1
            plain = size >= 34 and data[start + 12 : start + 14] == b"\x08\x00"
            if plain and part_of(*addresses(data, start + 26)) != part:
                continue
            packet = decode(seconds + micros * 1e-6, linktype, data[start:pos])
            if packet is None:
                continue
            if not plain and part_of(int(ip_address(packet.src)), int(ip_address(packet.dst))) != part:
                continue
            stats["decoded"] += 1
            yield packet
        stats["records"], stats["trailing_bytes"] = count, end - min(pos, end) if pos <= end else -1


def cv_flags(events):
    gaps = [b - a for a, b in zip(events, events[1:])]
    return len(events) >= SETTINGS.min_events and pstdev(gaps) / mean(gaps) <= CV_CUTOFF


def analyse(job):
    path, part, origin, window = job
    stats = Counter()
    flows = build_flows(packets(path, part, stats))
    stats["flows"] = len(flows)
    clients = defaultdict(set)
    for flow in flows:
        clients[flow.dst, flow.dport, flow.proto].add(flow.src)
    channels = []
    for conversation in group_conversations(flows):
        events = merge_bursts((f.start for f in conversation.flows), SETTINGS.burst_gap)
        if len(events) < SETTINGS.min_events:
            continue
        windows = defaultdict(list)
        for time in events:
            windows[int((time - origin) // window)].append(time)
        tested = {w: t for w, t in windows.items() if len(t) >= SETTINGS.min_events}
        channels.append({
            "name": str(conversation.channel),
            "role": ROLES.get(conversation.channel.src, "unlabelled"),
            "cv_flag": cv_flags(events),
            "windows": {w: [any(find_timing(t, conversation.channel.proto, SETTINGS)), cv_flags(t)]
                        for w, t in sorted(tested.items())},
            "times": events,
        })
    return stats, channels, [(str(a.channel), to_dict(a)) for a in detect(flows, SETTINGS)], dict(clients)


def main():
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in SCENARIOS:
        raise SystemExit(__doc__)
    c2, window = SCENARIOS[sys.argv[1]]
    path = sys.argv[2]
    with open(path, "rb") as f:
        f.seek(24)
        origin = struct.unpack("<I", f.read(4))[0]
    stats, channels, alerts, clients = Counter(), [], {}, defaultdict(set)
    with ProcessPoolExecutor(WORKERS) as pool:
        for s, c, a, k in pool.map(analyse, [(path, i, origin, window) for i in range(WORKERS)]):
            stats["decoded"] += s["decoded"]
            stats["flows"] += s["flows"]
            stats["records"], stats["trailing_bytes"] = s["records"], s["trailing_bytes"]
            channels += c
            alerts |= dict(a)
            for service, hosts in k.items():
                clients[service] |= hosts
    for alert in alerts.values():
        ch = alert["channel"]
        alert["clients"] = len(clients[ch["dst"], ch["dport"], ch["proto"]])

    print(json.dumps(stats))
    print("\n| Role | Channels | Pulsehunt | CV rule | Windows | Pulsehunt | CV rule |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for role in ("infected", "normal", "normal (less reliable)", "unlabelled"):
        rows = [c for c in channels if c["role"] == role]
        win = [flag for c in rows for flag in c["windows"].values()]
        print(f"| {role} | {len(rows)} | {sum(c['name'] in alerts for c in rows)} | "
              f"{sum(c['cv_flag'] for c in rows)} | {len(win)} | "
              f"{sum(w[0] for w in win)} | {sum(w[1] for w in win)} |")
    print(f"\nPrimary: {c2} flagged = {c2 in alerts}")
    for c in channels:
        if c["name"] == c2:
            print(f"  {len(c['times'])} check-ins, CV rule = {c['cv_flag']}, windows = {c['windows']}")
    if len(sys.argv) > 3:
        with open(sys.argv[3], "w") as f:
            json.dump({"stats": stats, "alerts": alerts, "channels": channels}, f)


if __name__ == "__main__":
    main()
