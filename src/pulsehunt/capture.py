"""Read pcap and pcapng files and decode packets down to TCP/UDP headers.

Written against the file formats directly, with no dependencies. Captures are
untrusted input: malformed packets are skipped, while a malformed file raises
CaptureError. Records are streamed, so file size does not bound memory use.
"""

from __future__ import annotations

import ipaddress
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO

MAX_RECORD = 64 * 1024 * 1024  # refuse absurd lengths instead of allocating them

TCP, UDP = 6, 17
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10

_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class CaptureError(ValueError):
    """The file is not a readable capture."""


@dataclass(frozen=True, slots=True)
class Packet:
    time: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    payload: int  # transport payload length in bytes
    flags: int = 0
    seq: int = 0


def read_packets(stream: BinaryIO) -> Iterator[Packet]:
    """Yield every decodable TCP/UDP packet in a pcap or pcapng stream."""
    for time, linktype, frame in _read_frames(stream):
        packet = decode(time, linktype, frame)
        if packet is not None:
            yield packet


def _read_frames(stream: BinaryIO) -> Iterator[tuple[float, int, bytes]]:
    magic = stream.read(4)
    if magic in _PCAP_MAGIC:
        yield from _read_pcap(stream, *_PCAP_MAGIC[magic])
    elif magic == _PCAPNG_MAGIC:
        yield from _read_pcapng(stream)
    else:
        raise CaptureError("not a pcap or pcapng file")


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    if not 0 <= size <= MAX_RECORD:
        raise CaptureError(f"implausible record length {size}")
    data = stream.read(size)
    if len(data) != size:
        raise CaptureError("capture is truncated")
    return data


def _read_pcap(stream: BinaryIO, endian: str, tick: float):
    header = _read_exact(stream, 20)
    linktype = struct.unpack(endian + "I", header[16:20])[0] & 0xFFFF
    record = struct.Struct(endian + "IIII")
    while head := stream.read(16):
        if len(head) < 16:
            raise CaptureError("capture is truncated")
        seconds, fraction, captured, _ = record.unpack(head)
        yield seconds + fraction * tick, linktype, _read_exact(stream, captured)


def _read_pcapng(stream: BinaryIO):
    endian = "<"
    interfaces: list[tuple[int, float, int]] = []  # linktype, tick, offset
    kind_raw = _PCAPNG_MAGIC
    while kind_raw:
        if len(kind_raw) < 4:
            raise CaptureError("capture is truncated")
        length_raw = _read_exact(stream, 4)
        prefix = b""
        if kind_raw == _PCAPNG_MAGIC:  # new section, may change byte order
            prefix = _read_exact(stream, 4)
            if prefix == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif prefix == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise CaptureError("bad pcapng byte-order magic")
            interfaces = []
        kind = struct.unpack(endian + "I", kind_raw)[0]
        length = struct.unpack(endian + "I", length_raw)[0]
        body = _read_exact(stream, length - 12 - len(prefix))
        _read_exact(stream, 4)  # trailing copy of the length

        if kind == 1:  # interface description
            if len(body) < 8:
                raise CaptureError("short interface block")
            linktype = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append((linktype, *_clock_options(body[8:], endian)))
        elif kind == 6:  # enhanced packet
            if len(body) < 20:
                raise CaptureError("short packet block")
            index, high, low, captured, _ = struct.unpack(endian + "5I", body[:20])
            if index >= len(interfaces) or captured > len(body) - 20:
                raise CaptureError("inconsistent packet block")
            linktype, tick, offset = interfaces[index]
            time = ((high << 32) | low) * tick + offset
            yield time, linktype, body[20 : 20 + captured]
        kind_raw = stream.read(4)


def _clock_options(options: bytes, endian: str) -> tuple[float, int]:
    tick, offset, pos = 1e-6, 0, 0
    while pos + 4 <= len(options):
        code, size = struct.unpack_from(endian + "HH", options, pos)
        value = options[pos + 4 : pos + 4 + size]
        if code == 0:
            break
        if code == 9 and len(value) == 1:
            exponent = value[0] & 0x7F
            tick = 2.0**-exponent if value[0] & 0x80 else 10.0**-exponent
        elif code == 14 and len(value) == 8:
            offset = struct.unpack(endian + "q", value)[0]
        pos += 4 + size + (-size % 4)
    return tick, offset


def decode(time: float, linktype: int, frame: bytes) -> Packet | None:
    """Decode one link-layer frame, or return None if it is not usable TCP/UDP."""
    try:
        ip = _strip_link_layer(linktype, frame)
        return _decode_ip(time, ip) if ip else None
    except (struct.error, IndexError, ValueError):
        return None


def _strip_link_layer(linktype: int, frame: bytes) -> bytes | None:
    if linktype == 1:  # Ethernet
        pos = 12
        ethertype = struct.unpack_from("!H", frame, pos)[0]
        while ethertype in (0x8100, 0x88A8):  # VLAN tags, possibly stacked
            pos += 4
            ethertype = struct.unpack_from("!H", frame, pos)[0]
        return frame[pos + 2 :] if ethertype in (0x0800, 0x86DD) else None
    if linktype == 113:  # Linux "any" device
        return frame[16:]
    if linktype == 276:  # Linux "any" device, v2
        return frame[20:]
    if linktype == 0:  # BSD loopback
        return frame[4:]
    if linktype in (12, 101, 228, 229):  # raw IP
        return frame
    return None


def _decode_ip(time: float, ip: bytes) -> Packet | None:
    version = ip[0] >> 4
    if version == 4:
        header = (ip[0] & 0x0F) * 4
        total, _, fragment = struct.unpack_from("!HHH", ip, 2)
        if header < 20 or fragment & 0x1FFF:  # later fragments carry no ports
            return None
        proto, src, dst = ip[9], ip[12:16], ip[16:20]
        # total == 0 happens when the NIC does segmentation offload
        size = (total or len(ip)) - header
        segment = ip[header:]
    elif version == 6:
        size, proto = struct.unpack_from("!HB", ip, 4)
        src, dst, segment = ip[8:24], ip[24:40], ip[40:]
        while proto in (0, 43, 60):  # hop-by-hop, routing, destination options
            extension = (segment[1] + 1) * 8
            proto, segment, size = segment[0], segment[extension:], size - extension
    else:
        return None

    if proto == TCP:
        sport, dport, seq = struct.unpack_from("!HHI", segment)
        header, flags = (segment[12] >> 4) * 4, segment[13]
    elif proto == UDP:
        sport, dport = struct.unpack_from("!HH", segment)
        header, flags, seq = 8, 0, 0
    else:
        return None
    return Packet(
        time, str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst)),
        sport, dport, proto, max(0, size - header), flags, seq,
    )
