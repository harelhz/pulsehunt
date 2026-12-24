import io
import random
import struct

import pytest

from pulsehunt.capture import CaptureError, decode, read_packets
from pulsehunt.synthetic import tcp_connection, write_pcap

FRAMES = tcp_connection(1000.5, "10.0.0.1", "192.0.2.9", 40000, 443, 100, 300, 5)


def pcap_bytes(frames=FRAMES):
    out = io.BytesIO()
    write_pcap(out, frames)
    return out.getvalue()


def block(kind, body, endian):
    body += bytes(-len(body) % 4)
    size = struct.pack(endian + "I", len(body) + 12)
    return struct.pack(endian + "I", kind) + size + body + size


def test_reads_pcap():
    packets = list(read_packets(io.BytesIO(pcap_bytes())))
    assert len(packets) == 6
    assert packets[0].time == pytest.approx(1000.5)
    assert (packets[0].src, packets[0].dport) == ("10.0.0.1", 443)
    assert [p.payload for p in packets] == [0, 0, 100, 300, 0, 0]


@pytest.mark.parametrize("endian", ["<", ">"])
def test_reads_pcapng_with_nanosecond_clock(endian):
    ticks = 1_700_000_000_250_000_000
    frame = FRAMES[0][1]
    data = (
        block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1), endian)
        + block(1, struct.pack(endian + "HHI", 1, 0, 0)
                + struct.pack(endian + "HHB3x", 9, 1, 9), endian)
        + block(6, struct.pack(endian + "5I", 0, ticks >> 32, ticks & 0xFFFFFFFF,
                               len(frame), len(frame)) + frame, endian)
    )
    (packet,) = read_packets(io.BytesIO(data))
    assert packet.time == pytest.approx(1_700_000_000.25, abs=1e-5)


def test_decodes_vlan_and_ipv6_extension_header():
    udp = struct.pack("!HHHH", 5000, 53, 12, 0) + b"abcd"
    extension = bytes([17, 0]) + bytes(6)
    ip = struct.pack("!IHBB", 0x60000000, len(udp) + 8, 0, 64) + bytes(15) + b"\x01"
    ip += bytes(15) + b"\x02" + extension + udp
    packet = decode(0, 1, bytes(12) + b"\x81\x00\x00\x05\x86\xdd" + ip)
    assert (packet.src, packet.dst, packet.dport, packet.payload) == ("::1", "::2", 53, 4)


def test_rejects_other_files_and_truncation():
    with pytest.raises(CaptureError):
        list(read_packets(io.BytesIO(b"hello world")))
    with pytest.raises(CaptureError):
        list(read_packets(io.BytesIO(pcap_bytes()[:-3])))


def test_corrupt_input_never_crashes():
    rng, original = random.Random(1), pcap_bytes()
    for _ in range(3000):
        data = bytearray(original)
        for _ in range(rng.randrange(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            list(read_packets(io.BytesIO(data)))
        except CaptureError:
            pass
