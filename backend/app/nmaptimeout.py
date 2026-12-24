"""How long an nmap task may run, and what to queue when it runs out.

The limits are 25% over the 95th percentile of completed runs on a busy
engagement: about 17 minutes for a TCP sweep of every port, 37 for the UDP
list. nmap says nothing about a host until it has finished it, so a timed-out
full sweep cannot say which ports it got through. It is re-queued in slices
instead: each slice that finishes is recorded and never scanned again.
"""
from __future__ import annotations

import re

TCP_LIMIT = 22 * 60
UDP_LIMIT = 47 * 60
#: A slice this small that still runs out is the host, not the size of the job.
SMALLEST_SLICE = 4096
SLICES = 4
TIMED_OUT = "timed out after"

_HOST = re.compile(r"<host[ >].*?</host>", re.S)
_NAME = re.compile(r'<(?:address addr|hostname name)="([^"]+)"')


def limit(args: dict) -> int:
    """Seconds one run gets. A task's own `timeout_seconds` wins."""
    own = args.get("timeout_seconds")
    if isinstance(own, (int, float)) and own > 0:
        return int(own)
    return UDP_LIMIT if args.get("technique") == "udp" else TCP_LIMIT


def salvage(xml: str) -> tuple[str, set[str]]:
    """The finished hosts of a cut-off report, closed so it parses. -> (xml, names)

    ("", set()) when no host got that far.
    """
    hosts = _HOST.findall(xml or "")
    if not hosts:
        return "", set()
    head = xml[:xml.index(hosts[0])]
    names = {n.lower() for h in hosts for n in _NAME.findall(h)}
    return head + "\n".join(hosts) + "\n</nmaprun>\n", names


def _ranges(spec: str) -> list[tuple[int, int]] | None:
    """`22,80,1000-2000`, `-` as ranges; None for anything else (T:/U:, names)."""
    out = []
    for part in spec.replace(" ", "").split(","):
        m = re.fullmatch(r"(\d*)-(\d*)|(\d+)", part)
        if not m:
            return None
        if m.group(3):
            a = b = int(m.group(3))
        else:
            a, b = int(m.group(1) or 1), int(m.group(2) or 65535)
        if not 0 <= a <= b <= 65535:
            return None
        out.append((a, b))
    return out


def _slices(ranges: list[tuple[int, int]], n: int) -> list[str]:
    total = sum(b - a + 1 for a, b in ranges)
    size = -(-total // n)
    out, part, room = [], [], size
    for a, b in ranges:
        while a <= b:
            end = min(b, a + room - 1)
            part.append(str(a) if a == end else f"{a}-{end}")
            room -= end - a + 1
            a = end + 1
            if not room:
                out.append(",".join(part))
                part, room = [], size
    if part:
        out.append(",".join(part))
    return out


def narrow(args: dict, done: set[str]) -> list[dict]:
    """The args of the tasks that finish a timed-out one; [] when it cannot
    be cut any smaller."""
    given = args.get("targets") or args.get("target") or []
    if isinstance(given, str):
        given = re.split(r"[\s,]+", given.strip())
    left = [t for t in given if t and str(t).lower() not in done]
    if not left:
        return []
    base = {k: v for k, v in args.items() if k != "target"}
    if len(left) < len(given):
        return [{**base, "targets": left}]
    if len(left) > 1:
        half = len(left) // 2
        return [{**base, "targets": left[:half]}, {**base, "targets": left[half:]}]
    spec, extra = str(args.get("ports") or ""), str(args.get("extra") or "")
    if not spec and "-p-" in extra.split():
        spec = "-"
        base["extra"] = " ".join(x for x in extra.split() if x != "-p-")
    ranges = _ranges(spec) if spec else None
    if ranges is None or sum(b - a + 1 for a, b in ranges) <= SMALLEST_SLICE:
        return []
    return [{**base, "targets": left, "ports": p} for p in _slices(ranges, SLICES)]
