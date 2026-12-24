# Scoring rules for CTU-13 scenario 13

Written on 2026-12-24, before Pulsehunt was run on this capture and before the
capture was opened. Detector code and thresholds stay unchanged for this run.

**Known beforehand.** While choosing the capture, samples of the dataset's Bro
logs were read. A two-hour stretch of the C2 channel showed gaps near 300 s, and
a later 20-minute stretch looked less regular. This is therefore not a blind test.

**Data.** `capture20110815-3.truncated.pcap.bz2`, 883,604,288 bytes, CTU
Malware-Capture-Botnet-54 (Virut). Host roles come from the dataset README:

| Role | Hosts |
|---|---|
| Infected | 147.32.84.165 |
| Normal | 147.32.84.170, 147.32.84.134, 147.32.84.164 |
| Normal, "not so reliable" | 147.32.87.36, 147.32.80.9, 147.32.87.11 |
| Unlabelled | everything else |

**Primary question.** With default settings on the whole capture, is
147.32.84.165 -> 173.192.170.88:80/tcp flagged? One yes or no.
The dataset's flow labels mark this endpoint as C2; its README does not name it.

**Also reported**
1. Flagged channels opened by each role, out of channels with at least 10
   check-ins (the detector's minimum). Only the three normal hosts support a
   false-positive figure. Unlabelled alerts are unexplained, not false.
2. Other alerts on the infected host, listed separately, not counted as C2 hits.
3. The same counts in consecutive two-hour windows from the first packet.
4. The CV rule from `benchmarks/timing.py` with its synthetic cutoff of 0.64.

Any detector change made after seeing the results needs a different capture to
be evaluated fairly.
