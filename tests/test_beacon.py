import json
import math
import random

import pytest

from pulsehunt.beacon import Settings, find_rhythm, find_timing, is_beacon, merge_bursts
from pulsehunt.capture import UDP, Packet
from pulsehunt.cli import main
from pulsehunt.flows import build_flows
from pulsehunt.stats import log_binomial_tail
from pulsehunt.synthetic import beacon, human, multi_beat, poisson, tcp_connection, write_pcap


@pytest.mark.parametrize("k,n,p", [(3, 10, 0.2), (1, 5, 0.5), (10, 10, 0.3)])
def test_binomial_tail_matches_direct_sum(k, n, p):
    direct = sum(math.comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k, n + 1))
    assert log_binomial_tail(k, n, p) == pytest.approx(math.log(direct))


def test_recovers_period_despite_jitter():
    rhythm = find_rhythm(beacon(random.Random(1), 60, 300, jitter=0.2))
    assert is_beacon(rhythm, Settings())
    assert 240 <= rhythm.period <= 300


@pytest.mark.parametrize("model", [poisson, human])
def test_benign_timing_is_rarely_flagged(model):
    rng = random.Random(2)
    flagged = sum(is_beacon(find_rhythm(model(rng, 40, 120)), Settings())
                  for _ in range(300))
    assert flagged <= 3


def test_bursts_collapse():
    assert merge_bursts([0, 0.5, 1.0, 60, 60.1], 2.0) == [0, 60]


def udp_events(times):
    flows = build_flows(Packet(t, "c", "s", 5000, 9999, UDP, 10) for t in times)
    return merge_bursts((f.start for f in flows), 2.0)


@pytest.mark.parametrize("mean_gap", [20, 30, 60, 120])
def test_idle_timeout_does_not_make_random_udp_look_regular(mean_gap):
    rng = random.Random(5)
    flagged = sum(any(find_timing(udp_events(poisson(rng, 400, mean_gap)), UDP))
                  for _ in range(50))
    assert flagged <= 1


@pytest.mark.parametrize("period", [31, 60, 600])
def test_regular_udp_is_still_found(period):
    events = udp_events(beacon(random.Random(6), 40, period))
    assert any(find_timing(events, UDP))


def test_too_few_events():
    assert find_rhythm([1, 2, 3]) is None


def write_capture(path, times):
    frames = []
    for i, time in enumerate(times):
        frames += tcp_connection(1000 + time, "10.0.0.5", "203.0.113.66",
                                 40000 + i, 443, 200, 400, i + 1)
    with open(path, "wb") as stream:
        write_pcap(stream, frames)


def test_cli_end_to_end(tmp_path, capsys):
    path = tmp_path / "x.pcap"
    write_capture(path, beacon(random.Random(3), 40, 60, 0.1))
    assert main([str(path), "--json"]) == 1
    (alert,) = json.loads(capsys.readouterr().out)
    assert alert["channel"]["dst"] == "203.0.113.66"
    assert alert["events"] == 40


def test_cli_reports_a_double_beat(tmp_path, capsys):
    path = tmp_path / "x.pcap"
    write_capture(path, multi_beat(random.Random(4), 40, 300, (37,)))
    assert main([str(path), "--json"]) == 1
    (alert,) = json.loads(capsys.readouterr().out)
    assert alert["rhythm"] is None
    assert alert["cycle"]["period"] == pytest.approx(300, abs=1)
    assert main([str(path)]) == 1
    assert "repeats every 300" in capsys.readouterr().out


def test_cli_exit_codes(tmp_path):
    quiet = tmp_path / "quiet.pcap"
    write_capture(quiet, [1, 50, 400])
    assert main([str(quiet)]) == 0
    assert main([str(tmp_path / "missing.pcap")]) == 2
