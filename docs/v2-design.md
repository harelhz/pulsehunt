# Version 2: detecting cycles

**Problem.** Version 1 missed malware that connects twice every 300 seconds. Its
gaps alternate between about 35 and 263 seconds, so no single band holds 70%.

**Task.** Write `find_cycle` in `src/pulsehunt/cycle.py`. The targets are in
`tests/test_cycle.py`.

## Decisions to make

1. **What repeats?** Which quantity stays near 300 s even when a beat is skipped
   or an extra connection appears?
2. **Which periods to try?** Trying more finds more but costs time and
   significance. Can the data suggest candidates?
3. **How much wobble to allow?** Fixed seconds, a share of the period, or both?
4. **What would chance produce?** Busy channels match any period by luck, and
   bursty browsing more so. The null model has to account for both.
5. **Which multiple is the answer?** 300 s also repeats at 600 and 900 s.

## Candidate methods

| Method | Strength | Weakness |
|---|---|---|
| Differences between all pairs of events | Ignores extra events, no fixed grid | Quadratic unless limited |
| Folding time onto a trial period | Shows the beat pattern directly | Slow drift smears it |
| Autocorrelation of binned counts | Fast on long channels | Bin size matters, harmonics |

## Rules

- CTU-13 scenario 13 may be used for development, because its answers are known.
  It can no longer be used to claim performance.
- The final test needs a capture nobody has tuned on. Scoring rules are committed
  **and pushed** before it is opened, so the order can be verified this time.
- `find_cycle` is connected to `detect` only once every target passes.

## After that

Rank alerts by context (rare destination, few clients, minimum duration). Timing
cannot separate malware from software that polls on a schedule.
