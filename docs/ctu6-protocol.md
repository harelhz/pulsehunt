# Scoring rules for CTU-13 scenario 6

Published before the capture was downloaded. The git history on GitHub shows the
order. The detector is version 2 as of this commit and stays unchanged for the run.
The capture is scored once, and the result is published whatever it is.

**Known beforehand.** This is not fully blind. While choosing captures, small
samples of the dataset's logs showed a handful of check-ins on the main channel,
with gaps between about 19 and 38 seconds, and connections lasting under a second.
Version 2 was not tuned on them. Scenario 6 comes from the same network, normal
hosts and week as scenario 13, so it is not an independent environment. Only the
malware family is new.

**Data.** `capture20110816.truncated.pcap.bz2`, 602,748,112 bytes, from CTU
Malware-Capture-Botnet-47 (DonBot), about 2 hours of infection.

| Role | Hosts |
|---|---|
| Infected | 147.32.84.165 |
| Normal | 147.32.84.170, 147.32.84.134, 147.32.84.164 |
| Normal, "not so reliable" | 147.32.87.36, 147.32.80.9, 147.32.87.11 |
| Unlabelled | everything else |

**Primary question.** With default settings on the whole capture, is
147.32.84.165 -> 91.212.135.158:5678/tcp flagged? One yes or no. The dataset's
flow rules label this endpoint as C2.

**Also reported**
1. Flagged channels by role, out of channels with at least 10 check-ins, and the
   total number of alerts. Unlabelled alerts are unexplained, not false.
2. Every other channel of the infected host that is flagged, and every other
   endpoint the dataset's rules label as C2 with at least 10 check-ins.
3. The same counts in consecutive 30-minute windows, because the infection lasts
   only two hours.
4. The CV rule with cutoff 0.64, and version 1 (commit `4ad9834`) on the same file.

**What would count as failure.** The primary channel is not flagged. Separately,
if at least as large a share of normal-host channels is flagged as in scenario 13
(13 of 34), the false-alarm problem is confirmed rather than improved.
