"""Draw docs/rhythm.svg from the JSON written by ctu13.py."""

import json
import sys

CHANNEL = "147.32.84.165 -> 173.192.170.88:80/tcp"
W, H, LEFT, RIGHT, TOP, BOTTOM = 860, 400, 64, 150, 84, 52
INK, MUTED, GRID, BLUE = "#191919", "#666666", "#e6e6e6", "#257de0"

with open(sys.argv[1]) as f:
    data = json.load(f)
times = next(c["times"] for c in data["channels"] if c["name"] == CHANNEL)
gaps = [(a, b - a) for a, b in zip(times, times[1:])]
hours, top = (times[-1] - times[0]) / 3600, 400


def x(h):
    return LEFT + h / hours * (W - LEFT - RIGHT)


def y(seconds):
    return H - BOTTOM - seconds / top * (H - TOP - BOTTOM)


out = [
    f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" '
    'font-family="system-ui, -apple-system, Segoe UI, Helvetica, Arial, sans-serif">',
    "<title>Waiting time between malware connections over 14 hours, forming two bands "
    "near 35 and 263 seconds</title>",
    f'<rect width="{W}" height="{H}" rx="8" fill="#ffffff"/>',
    f'<text x="24" y="34" font-size="18" font-weight="600" fill="{INK}">'
    "Malware has a heartbeat</text>",
    f'<text x="24" y="57" font-size="13" fill="{MUTED}">Each dot is the wait, in seconds, '
    "before a real infected computer contacts its control server again</text>",
]
for tick in range(0, top + 1, 100):
    out.append(f'<line x1="{LEFT}" x2="{W - RIGHT}" y1="{y(tick):.1f}" y2="{y(tick):.1f}" stroke="{GRID}"/>')
    out.append(f'<text x="{LEFT - 10}" y="{y(tick) + 4:.1f}" font-size="12" text-anchor="end" fill="{MUTED}">{tick}</text>')
for tick in range(0, int(hours) + 1, 2):
    out.append(f'<text x="{x(tick):.1f}" y="{H - BOTTOM + 20}" font-size="12" text-anchor="middle" fill="{MUTED}">{tick}</text>')
out.append(f'<text x="{(LEFT + W - RIGHT) / 2}" y="{H - 12}" font-size="12" text-anchor="middle" fill="{MUTED}">hours since first contact</text>')
for start, gap in gaps:
    out.append(f'<circle cx="{x((start - times[0]) / 3600):.1f}" cy="{y(gap):.1f}" r="4" '
               f'fill="{BLUE}" fill-opacity="0.65" stroke="#ffffff" stroke-width="0.75"/>')
for value, label in ((263, "long wait, ~263 s"), (35, "short wait, ~35 s")):
    out.append(f'<text x="{W - RIGHT + 14}" y="{y(value) + 4:.1f}" font-size="13" fill="{INK}">{label}</text>')
out.append(f'<text x="{W - RIGHT + 14}" y="{y(35) + 22:.1f}" font-size="12" fill="{MUTED}">together, about 300 s</text>')
out.append("</svg>")
with open("docs/rhythm.svg", "w") as f:
    f.write("\n".join(out) + "\n")
