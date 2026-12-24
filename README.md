# Pulsehunt

[![tests](https://github.com/harelhz/pulsehunt/actions/workflows/tests.yml/badge.svg)](https://github.com/harelhz/pulsehunt/actions/workflows/tests.yml)

**Finds malware by its heartbeat.** Infected computers keep calling home to
their control server. Encryption hides what they say, but not *when* they say it.
Pulsehunt reads recorded network traffic, looks for that rhythm and explains
every alert.

![Waits between connections from a real infected computer form two clear bands](docs/rhythm.svg)

## Try it

Python 3.11+, nothing to install.

```bash
git clone https://github.com/harelhz/pulsehunt && cd pulsehunt
export PYTHONPATH=src
python3 benchmarks/make_demo.py     # hide one beacon among 80 browsing channels
python3 -m pulsehunt demo.pcap      # find it
```

Output, shortened:

```
[BEACON] 10.0.0.14 -> 203.0.113.66:443/tcp
  rhythm    every ~53.1s (42.2-60.1s)
  coverage  89 of 89 gaps (100%) fall in that band
  chance    p = 10^-72 if connections were random
  payload   100% of connections send about 215 bytes
  service   no other host uses it in this capture
```

## How it works

| Step | What happens |
|---|---|
| **Read** | Decodes pcap and pcapng files from raw bytes, with no libraries |
| **Rebuild** | Turns packets into connections, handling retries and port reuse |
| **Detect** | Looks for one steady wait, or a repeating cycle of several, then tests whether chance could explain it |

The core is two short files: [beacon.py](src/pulsehunt/beacon.py) for steady waits and
[cycle.py](src/pulsehunt/cycle.py) for cycles ([how it works](docs/v2-design.md)).

## Tested on real malware

Two recordings of a university network, each with one infected computer inside.
The scoring rules were fixed before each run.

| | First capture | New capture |
|---|---|---|
| Malware | Virut | DonBot |
| Traffic | 16 hours, 50.8M packets | 2 hours, 38.7M packets |
| Main control server, version 1 | missed | **found** |
| Main control server, version 2 | **found**, but built knowing the answer | **found**, [rules published first](docs/ctu6-protocol.md) |
| Main control server, simple rule* | missed | **found** |
| Known-normal channels flagged, version 2 | 13 of 34 | 10 of 18 |
| Known-normal channels flagged, simple rule* | 12 of 34 | 5 of 18 |

*Flags any channel whose waits vary little (low coefficient of variation).

- **What works:** it finds the main control server in both captures, including one
  that connects twice per cycle, which the simple rule misses.
- **What does not:** far too many false alarms, more than the simple rule. Normal software keeps schedules
  too, and timing alone cannot tell them apart.

[Full results, including simulated traffic and limitations](docs/results.md)

## Next

Rank alerts by context, such as how rare a destination is, to cut false alarms.

## Credits

Malware traffic: Garcia, Sebastian. *Malware Capture Facility Project*.
Retrieved from https://stratosphereips.org. Built with help from Claude Code.
Released under the [MIT License](LICENSE).
