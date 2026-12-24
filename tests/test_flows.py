from pulsehunt.capture import ACK, FIN, RST, SYN, TCP, UDP, Packet
from pulsehunt.flows import build_flows


def tcp(time, flags, seq=1, reverse=False, size=0):
    ends = ("s", "c", 443, 5000) if reverse else ("c", "s", 5000, 443)
    return Packet(time, *ends, TCP, size, flags, seq)


def test_counts_both_directions_as_one_flow():
    (flow,) = build_flows([tcp(0, SYN), tcp(1, SYN | ACK, reverse=True),
                           tcp(2, ACK, size=10), tcp(3, ACK, reverse=True, size=99)])
    assert (flow.src, flow.sent, flow.received) == ("c", 10, 99)


def test_syn_retransmission_is_not_a_new_flow():
    assert len(build_flows([tcp(0, SYN), tcp(1, SYN), tcp(3, SYN)])) == 1


def test_retry_after_a_refusal_is_not_a_new_flow():
    refused = Packet(1, "s", "c", 443, 5000, TCP, 0, RST | ACK, 0)
    assert len(build_flows([tcp(0, SYN), refused, tcp(2, SYN)])) == 1


def test_port_reuse_after_close_is_a_new_flow():
    assert len(build_flows([tcp(0, SYN), tcp(1, FIN | ACK), tcp(2, SYN, seq=9)])) == 2


def test_client_is_identified_when_syn_was_missed():
    (flow,) = build_flows([tcp(0, SYN | ACK, reverse=True), tcp(1, ACK, size=5)])
    assert (flow.src, flow.dport, flow.sent) == ("c", 443, 5)


def test_udp_splits_on_idle():
    packets = [Packet(t, "c", "s", 5000, 53, UDP, 8) for t in (0, 5, 100)]
    assert len(build_flows(packets)) == 2
