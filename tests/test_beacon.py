import json
import math
import random

import pytest

from pulsehunt.beacon import (Settings, _log_binomial_tail, find_rhythm, is_beacon,
                              merge_bursts)
from pulsehunt.cli import main
from pulsehunt.synthetic import beacon, human, poisson, tcp_connection, write_pcap


@pytest.mark.parametrize("k,n,p", [(3, 10, 0.2), (1, 5, 0.5), (10, 10, 0.3)])
def test_binomial_tail_matches_direct_sum(k, n, p):
    direct = sum(math.comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k, n + 1))
    assert _log_binomial_tail(k, n, p) == pytest.approx(math.log(direct))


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


def test_cli_exit_codes(tmp_path):
    quiet = tmp_path / "quiet.pcap"
    write_capture(quiet, [1, 50, 400])
    assert main([str(quiet)]) == 0
    assert main([str(tmp_path / "missing.pcap")]) == 2
