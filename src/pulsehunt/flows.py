"""Group packets into connections, and connections into conversations."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from .capture import ACK, FIN, RST, SYN, TCP, UDP, Packet

IDLE_TIMEOUT = {TCP: 300.0, UDP: 30.0}


@dataclass(slots=True)
class Flow:
    src: str  # the side that opened the connection
    dst: str
    sport: int
    dport: int
    proto: int
    start: float
    last: float
    seq: int = 0
    sent: int = 0
    received: int = 0
    closing: bool = False


@dataclass(frozen=True, slots=True)
class Channel:
    """One client repeatedly contacting one service."""

    src: str
    dst: str
    dport: int
    proto: int

    def __str__(self) -> str:
        name = {TCP: "tcp", UDP: "udp"}[self.proto]
        host = f"[{self.dst}]" if ":" in self.dst else self.dst
        return f"{self.src} -> {host}:{self.dport}/{name}"


@dataclass(slots=True)
class Conversation:
    channel: Channel
    flows: list[Flow] = field(default_factory=list)


def build_flows(packets: Iterable[Packet]) -> list[Flow]:
    """Reassemble bidirectional connections, ordered by start time."""
    active: dict[tuple, Flow] = {}
    flows: list[Flow] = []
    for packet in packets:
        here, there = (packet.src, packet.sport), (packet.dst, packet.dport)
        key = (min(here, there), max(here, there), packet.proto)
        flow = active.get(key)
        if flow is None or _starts_new(flow, packet):
            flow = Flow(
                packet.src, packet.dst, packet.sport, packet.dport, packet.proto,
                packet.time, packet.time, packet.seq,
            )
            if packet.flags & SYN and packet.flags & ACK:
                # We missed the SYN; the sender of a SYN-ACK is the server.
                flow.src, flow.dst = flow.dst, flow.src
                flow.sport, flow.dport = flow.dport, flow.sport
            active[key] = flow
            flows.append(flow)
        flow.last = max(flow.last, packet.time)
        if here == (flow.src, flow.sport):
            flow.sent += packet.payload
        else:
            flow.received += packet.payload
        flow.closing |= bool(packet.flags & (FIN | RST))
    return sorted(flows, key=lambda f: f.start)


def _starts_new(flow: Flow, packet: Packet) -> bool:
    if packet.time - flow.last > IDLE_TIMEOUT[packet.proto]:
        return True
    opening = packet.flags & SYN and not packet.flags & ACK
    # A repeated SYN with the same sequence number is only a retransmission.
    # That includes a client retrying after the server refused with a reset.
    return bool(opening and packet.seq != flow.seq)


def group_conversations(flows: Iterable[Flow]) -> list[Conversation]:
    groups: dict[Channel, Conversation] = {}
    for flow in flows:
        channel = Channel(flow.src, flow.dst, flow.dport, flow.proto)
        groups.setdefault(channel, Conversation(channel)).flows.append(flow)
    return list(groups.values())


def clients_per_service(flows: Iterable[Flow]) -> dict[tuple[str, int, int], int]:
    clients: dict[tuple[str, int, int], set[str]] = defaultdict(set)
    for flow in flows:
        clients[flow.dst, flow.dport, flow.proto].add(flow.src)
    return {service: len(hosts) for service, hosts in clients.items()}
