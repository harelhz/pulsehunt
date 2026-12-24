# How cycle detection works

Version 1 looked for one typical gap and missed malware that connects twice
every 300 seconds. Version 2 also looks for **echoes**: if a cycle of length T is
real, most connections are followed by another one T seconds later.

The code is [cycle.py](../src/pulsehunt/cycle.py).

## The decisions

1. **What repeats?** The time from a connection to its echo. Every beat has its
   own echo one cycle later, so the number of beats does not matter. A skipped or
   extra connection only spoils its own echo.
2. **Which periods to try?** Differences between each event and the next 15 pile
   up at the cycle length. The 40 largest piles are tested.
3. **How much wobble?** 2% of the period, at least 1 second. Cycles under 5
   seconds are ignored, because the tolerance would swallow them.
4. **What would chance produce?** With k events in the period-wide window around
   the expected echo, one lands within tolerance with probability
   1 - (1 - 2 x tolerance / period)^k. Using local density matters: during a
   burst, almost any period finds a match.
5. **Which multiple?** 300 s also echoes at 600 and 900 s. The shortest period
   with at least 72% of the best support wins. With two or three beats, a gap
   inside the cycle can reach at most two thirds of the events, so it loses.

An alert needs an echo for 55% of events and p below 10^-6 after correcting for
the number of candidates. Events overlap, so p is a ranking score rather than an
exact probability.

## Why not fold time or use a Fourier transform?

Both need the clock to stay in phase for the whole capture. An outage or slow
drift breaks that. An echo only compares events one cycle apart.

## Known limits

- Sleep-based implants with heavy jitter have no fixed cycle. The gap test from
  version 1 still handles those, so both tests run.
- More than 15 connections per cycle hides the cycle.
- Four or more evenly spaced beats may be reported as their shorter spacing.
- Timing cannot separate malware from software that polls on a schedule. Ranking
  by context (rare destination, few clients, duration) is the next step.
