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
  chance    p = 10^-73 if connections were random
  payload   100% of connections send about 215 bytes
  service   no other host uses it in this capture
```

## How it works

| Step | What happens |
|---|---|
| **Read** | Decodes pcap and pcapng files from raw bytes, with no libraries |
| **Rebuild** | Turns packets into connections, handling retries and port reuse |
| **Detect** | Finds a narrow band holding most of the waits between connections, then tests whether chance could explain it |

The detector is about 150 lines: [beacon.py](src/pulsehunt/beacon.py).

## Tested on real malware

I ran it on 16 hours of university traffic, 50.8 million packets, with one
infected computer inside. I [fixed the scoring rules](docs/ctu13-protocol.md)
before the run.

- **It failed the main test.** The malware in the chart connects twice per
  cycle, and version 1 looks for a single wait.
- **It caught 1 of 4** labelled control channels. A common simple rule caught none.
- **It raises too many alerts.** 15 of 34 channels on known-normal computers
  were flagged, mostly on one machine. Some normal software is just as regular;
  the rest passed because version 1 accepts loose rhythms.

[Full results, including simulated traffic and limitations](docs/results.md)

## Next

1. Detect repeating cycles, not only single waits.
2. Rank alerts by context, such as how rare a destination is.
3. Test version 2 on a capture it has never seen.

## Credits

Malware traffic: Garcia, Sebastian. *Malware Capture Facility Project*.
Retrieved from https://stratosphereips.org. Built with help from Claude Code.
Released under the [MIT License](LICENSE).
