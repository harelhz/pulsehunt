# Full results

## Version 1 on real malware traffic

Tested on [CTU-13 scenario 13](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-54/):
16 hours of university traffic (50.8 million packets) including one machine
infected with Virut. The [scoring rules](ctu13-protocol.md) were written
before the run, and the detector was not changed.

**The main test failed.** Pulsehunt did not flag the chosen C2 channel,
`147.32.84.165 -> 173.192.170.88:80`, on the whole capture or in any two-hour
window. The CV rule missed it too.

| Role | Channels tested | Pulsehunt flags | CV rule flags |
|---|---:|---:|---:|
| Infected host | 144 | 15 | 16 |
| Normal hosts | 34 | 15 | 12 |
| Normal, less reliable | 2 | 1 | 1 |
| Unlabelled | 24,812 | 6,913 | 7,489 |

**Why it missed.** The implant works in 300-second cycles but often connects
twice per cycle, so gaps alternate between roughly 35 and 263 seconds. No single
band holds 70% of them. The synthetic models never included this pattern.

**Why it over-alerts.** Two causes, on the 15 flagged normal channels:

- Five are steady polling, every 31 seconds, 5 minutes or hour. Only context,
  not timing, can tell them from malware.
- Ten pass only because the detector accepts wide bands (upper edge 2 to 5 times
  the lower). They include DNS, 10-minute polling that skips turns, and two
  bursts lasting under a minute, because there is no minimum duration.

One computer, 147.32.84.229, is involved in 5,512 of all 6,944 alerts through UDP
traffic with thousands of peers. Unlabelled means unexplained, not benign.

**Two-hour windows**, as promised in the scoring rules:

| Role | Windows tested | Pulsehunt flags | CV rule flags |
|---|---:|---:|---:|
| Infected host | 229 | 59 | 81 |
| Normal hosts | 114 | 46 | 47 |
| Normal, less reliable | 8 | 1 | 0 |
| Unlabelled | 18,494 | 10,731 | 12,702 |

**Other alerts on the infected host.** Besides the C2 hit there were 14: nine
mail servers on port 25, a labelled mail proxy (212.117.171.138:65500), a
labelled ad server (98.126.71.122:80), 184.173.217.40:443, 195.113.232.83:80
and 65.55.72.199:443.

**Bugs found by review.** Neither explains the miss. A connection retried after a
refusal was counted as new, which changed one alert. The 30-second UDP cutoff
could make random traffic look regular. Both are fixed in version 2.

**How far to trust this.** It was not a blind test: parts of the dataset's logs
were read while choosing the capture. 13 of the 15 flagged normal channels
belong to one computer, so 15 of 34 is not a general false-alarm rate.

**Checked after the run.** The dataset's rules label four channels as C2 that
had enough check-ins to test. Pulsehunt flagged one, the CV rule none:

| C2 channel | Check-ins | Pulsehunt |
|---|---:|---|
| 173.192.170.88:80 (main test) | 426 | missed |
| 91.220.0.52:80 | 50 | flagged, every ~30 s |
| 60.190.223.75:888 | 26 | missed |
| 94.63.150.63:80 | 15 | missed |

The one detection was narrow: 71% coverage against a 70% threshold, from a
rhythm that covers only its last 18 minutes.

Reproduce with `benchmarks/ctu13.py` as it was at commit `4ad9834`, after unpacking the capture and converting
it with `editcap -F pcap`. Data: Garcia, Sebastian. Malware Capture Facility
Project. Retrieved from https://stratosphereips.org

## Version 2 on the same capture

**This is development data, not a fair test.** Version 2 was designed after
seeing these answers. A fair score needs a capture it has never seen.

| Role | Channels | Version 1 flags | Version 2 flags |
|---|---:|---:|---:|
| Infected host | 144 | 15 | 17 |
| Normal hosts | 34 | 15 | 13 |
| Normal, less reliable | 2 | 1 | 2 |
| Unlabelled | 24,812 / 24,802 | 6,913 | 7,346 |

| C2 channel | Check-ins | Version 1 | Version 2 |
|---|---:|---|---|
| 173.192.170.88:80 (main test) | 426 | missed | flagged, 300.0 s cycle |
| 91.220.0.52:80 | 50 | flagged | flagged |
| 60.190.223.75:888 | 26 | missed | missed |
| 94.63.150.63:80 | 15 | missed | flagged, barely |

- The main channel is also flagged in 7 of the 8 two-hour windows tested.
- 94.63.150.63 only just passes: p is about 10^-6, with 15 check-ins.
- **Total alerts rose from 6,944 to 7,378.** Cycles find more scheduled software
  as well as more malware. Ranking by context is needed before real use.
- Reported cycles can be a multiple of the true one: a 600 s poller that skips
  turns shows as 1,200 s.
- The two normal-host alerts from bursts under a minute are gone.

## Version 2 on a new capture

The detector and the [scoring rules](ctu6-protocol.md) were published in commit
`d9164a1`, before this capture was downloaded and scored once. GitHub proves the
rules came before these results, but the download time is only our own record.
[CTU-13 scenario 6](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-47/):
2 hours, 38.7 million packets, one machine infected with DonBot.

**Main test: passed.** `147.32.84.165 -> 91.212.135.158:5678` was flagged on the
whole capture and in all five windows (the last covers only 9 minutes). It has
201 connections, or 181 check-ins after merging those under 2 s apart. Most waits
are near 33 s or 42 s.

**This does not show that cycle detection helps.** Version 1 and the simple CV
rule flagged the channel too, and version 2 found it with version 1's gap test,
not with the new cycle test.

**False alarms: failed.** 10 of 18 channels on known-normal computers were
flagged. The rules set 13 of 34 or a larger share as failure.

| Role | Channels | Version 1 | Version 2 | CV rule |
|---|---:|---:|---:|---:|
| Infected host | 48 | 5 | 5 | 3 |
| Normal hosts | 18 | 10 | 10 | 5 |
| Normal, less reliable | 1 | 0 | 0 | 0 |
| Unlabelled | 6,557 | 3,191 | 2,243 | 3,969 |
| **Total alerts** | | **3,206** | **2,258** | **3,977** |

Channel counts are version 2's. Its 30% drop in alerts comes almost entirely from
the corrected UDP chance model and is all on unlabelled hosts. On the infected
and normal hosts, versions 1 and 2 flag exactly the same channels.

| Role, 30-minute windows | Windows | Version 2 | CV rule |
|---|---:|---:|---:|
| Infected host | 76 | 10 | 11 |
| Normal hosts | 43 | 14 | 13 |
| Normal, less reliable | 0 | 0 | 0 |
| Unlabelled | 7,950 | 1,308 | 5,447 |

- Version 1 was not scored per window.
- Other alerts on the infected host: DNS to 147.32.80.9, and unanswered
  connection attempts to three mail servers on port 25 (200.142.128.51,
  200.142.128.100, 180.222.96.138).
- No other endpoint labelled as C2 had 10 check-ins.
- 14 of the 18 normal channels, and 8 of the 10 flagged, belong to one computer,
  147.32.84.170, so this is not a general false-alarm rate. Most of
  the ten are steady polling or DNS. Three are clusters of connections about 3 s
  apart within 18 minutes. One (147.32.84.134 to port 993) is really a single
  open connection; without it the figure is 9 of 17.

**Bugs found by review after scoring.** They are not fixed yet, so that the
results match the published code:

- After 5 minutes of silence, an open TCP connection is counted as a new one.
  143 of the 354 TCP alerts have fewer than 10 real connection openings.
- The cycle test ignores the shortest gap our own processing allows, so very
  dense random traffic can look like a cycle. No sign of this was found here.
- One short UDP gap switches off the correction for the 30-second cutoff. At most
  16 alerts here are in doubt.

## Results on synthetic timing

`python3 benchmarks/timing.py` compares Pulsehunt with a simple rule that flags
channels whose gaps have a low coefficient of variation (CV).

| Traffic | Pulsehunt flags | CV rule flags |
|---|---:|---:|
| Benign: random arrivals | 0.0% | 0.3% |
| Benign: bursty browsing | 0.1% | 0.0% |
| Beacon: 0% jitter, 0% missed | 100.0% | 100.0% |
| Beacon: 20% jitter, 0% missed | 100.0% | 100.0% |
| Beacon: 50% jitter, 0% missed | 100.0% | 100.0% |
| Beacon: 80% jitter, 0% missed | 100.0% | 100.0% |
| Beacon: 0% jitter, 10% missed | 100.0% | 100.0% |
| Beacon: 20% jitter, 10% missed | 100.0% | 100.0% |
| Beacon: 50% jitter, 10% missed | 100.0% | 99.7% |
| Beacon: 80% jitter, 10% missed | 67.4% | 97.7% |
| Beacon: 0% jitter, 20% missed | 100.0% | 98.0% |
| Beacon: 20% jitter, 20% missed | 100.0% | 97.8% |
| Beacon: 50% jitter, 20% missed | 99.8% | 96.5% |
| Beacon: 80% jitter, 20% missed | 23.8% | 85.4% |
| Beacon: 20% jitter, one 8-hour outage | 100.0% | 0.0% |
| Beacon: two connections per 300 s cycle | 100.0% | 0.0% |

1,000 runs per row, 40 connections each. The main gain is robustness: one long
outage, such as a sleeping laptop, defeats the CV rule. The simple rule is better
when very high jitter is combined with missed check-ins.

The table is for version 2. Version 1 did better on two rows, 80% jitter with
10% missed (84.6%) and with 20% missed (39.7%), partly because it ignored the
minimum gap its own processing creates.

## Limitations

- **Too many alerts for real use.** Regular does not mean malicious: update
  checks, NTP and monitoring agents beacon too. See the real-traffic results.
- Reported cycles may be a multiple of the true one when check-ins are skipped.
- The synthetic figures come from simple timing models and did not predict
  performance on a real network.
- C2 inside one busy, long-lived connection is invisible. A quiet one is wrongly
  split into several (see the bugs above).
- Implants that rotate servers split their rhythm across channels.
- At least 10 check-ins are needed, so slow beacons need long captures.
- IP fragments after the first are ignored, and tunnels are not unpacked.
