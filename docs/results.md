# Full results

## Results on real malware traffic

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

Of the unlabelled alerts, 4,209 are clients of a single UDP service. Unlabelled
means unexplained, not benign.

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

Reproduce with `benchmarks/ctu13.py`, after unpacking the capture and converting
it with `editcap -F pcap`. Data: Garcia, Sebastian. Malware Capture Facility
Project. Retrieved from https://stratosphereips.org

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
| Beacon: 80% jitter, 10% missed | 84.6% | 97.7% |
| Beacon: 0% jitter, 20% missed | 100.0% | 98.0% |
| Beacon: 20% jitter, 20% missed | 100.0% | 97.8% |
| Beacon: 50% jitter, 20% missed | 100.0% | 96.5% |
| Beacon: 80% jitter, 20% missed | 39.7% | 85.4% |
| Beacon: 20% jitter, one 8-hour outage | 100.0% | 0.0% |

1,000 runs per row, 40 connections each. The main gain is robustness: one long
outage, such as a sleeping laptop, defeats the CV rule. The simple rule is better
when very high jitter is combined with missed check-ins.

An earlier version scanned bands only up to `r = 2` and caught 19% of beacons at
80% jitter. Adding wider bands fixed that; the table uses new random seeds.

## Limitations

- **Too many alerts for real use.** Regular does not mean malicious: update
  checks, NTP and monitoring agents beacon too. See the real-traffic results.
- **One gap length only.** Implants that make several connections per cycle can
  be missed, as happened above.
- The synthetic figures come from simple timing models and did not predict
  performance on a real network.
- C2 inside one long-lived connection is invisible, because only connection
  starts are timed.
- Implants that rotate servers split their rhythm across channels.
- At least 10 check-ins are needed, so slow beacons need long captures.
- IP fragments after the first are ignored, and tunnels are not unpacked.
