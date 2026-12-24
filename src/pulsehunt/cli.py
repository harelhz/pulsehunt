"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from datetime import UTC, datetime

from .beacon import Alert, Settings, detect
from .capture import CaptureError, read_packets
from .flows import build_flows

# Timing shows that a channel behaves like C2, not which technique it uses.
ATTACK_TACTIC = "TA0011 Command and Control"


def main(argv: list[str] | None = None) -> int:
    """Exit status: 0 nothing found, 1 alerts raised, 2 unreadable input."""
    defaults = Settings()
    parser = argparse.ArgumentParser(prog="pulsehunt", description=__doc__)
    parser.add_argument("capture", help="pcap or pcapng file")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--min-events", type=int, default=defaults.min_events)
    parser.add_argument("--min-coverage", type=float, default=defaults.min_coverage)
    args = parser.parse_args(argv)
    if args.min_events < 4:
        parser.error("--min-events must be at least 4")
    if not 0 < args.min_coverage <= 1:
        parser.error("--min-coverage must be between 0 and 1")

    try:
        with open(args.capture, "rb") as stream:
            flows = build_flows(read_packets(stream))
    except (OSError, CaptureError) as error:
        print(f"pulsehunt: {args.capture}: {error}", file=sys.stderr)
        return 2

    settings = Settings(min_events=args.min_events, min_coverage=args.min_coverage)
    alerts = detect(flows, settings)
    if args.json:
        print(json.dumps([to_dict(alert) for alert in alerts], indent=2))
    else:
        print(f"{len(flows)} connections analysed, {len(alerts)} beaconing channel(s)")
        for alert in alerts:
            print("\n" + explain(alert))
    return 1 if alerts else 0


def to_dict(alert: Alert) -> dict:
    data = asdict(alert)
    if alert.rhythm:
        data["rhythm"]["coverage"] = alert.rhythm.coverage
    data["log10_p"] = alert.log10_p
    data["attack_tactic"] = ATTACK_TACTIC
    return data


def explain(alert: Alert) -> str:
    first, last = (
        datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M:%S")
        for t in (alert.first, alert.last)
    )
    others = alert.clients - 1
    shared = "no other host uses it" if not others else f"{others} other host(s) use it"
    timing = []
    if rhythm := alert.rhythm:
        timing += [
            f"  rhythm    every ~{rhythm.period:.1f}s "
            f"({rhythm.low:.1f}-{rhythm.high:.1f}s)",
            f"  coverage  {rhythm.hits} of {rhythm.gaps} gaps "
            f"({rhythm.coverage:.0%}) fall in that band",
        ]
    if cycle := alert.cycle:
        timing.append(
            f"  cycle     repeats every {cycle.period:.1f}s: "
            f"{cycle.support:.0%} of check-ins have an echo one cycle later"
        )
    return "\n".join((
        f"[BEACON] {alert.channel}",
        *timing,
        f"  chance    p = 10^{alert.log10_p:.0f} if connections were random",
        f"  payload   {alert.size_consistency:.0%} of connections send "
        f"about {alert.typical_sent:.0f} bytes",
        f"  service   {shared} in this capture",
        f"  seen      {alert.events} check-ins, {first} to {last} UTC",
        f"  ATT&CK    {ATTACK_TACTIC}",
    ))
