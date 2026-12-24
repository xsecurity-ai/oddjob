"""How long an nmap task may run, and what to queue when it runs out.

The limits are 25% over the 95th percentile of completed runs on a busy
engagement: about 17 minutes for a TCP sweep of every port, 37 for the UDP
list. nmap says nothing about a host until it has finished it, so a timed-out
full sweep cannot say which ports it got through. It is re-queued in slices
instead: each slice that finishes is recorded and never scanned again.
"""
from __future__ import annotations

import ipaddress
import re

TCP_LIMIT = 22 * 60
UDP_LIMIT = 47 * 60
#: A slice this small that still runs out is the host, not the size of the job.
SMALLEST_SLICE = 4096
SLICES = 4
#: An untouched network this small is cut by port, not by address.
SMALLEST_NET = 16
TIMED_OUT = "timed out after"

#: A record with no other record starting inside it: a cut-off IPv4 report has
#: the IPv6 run's hosts appended inside its unfinished one.
_HOST = re.compile(r"<host[ >](?:(?!<host[ >]).)*?</host>", re.S)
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
    head = xml[:re.search(r"<host[ >]", xml).start()]
    names = {n.lower() for h in hosts for n in _NAME.findall(h)}
    return head + "\n".join(hosts) + "\n</nmaprun>\n", names


def _ranges(spec: str) -> list[tuple[str, int, int]] | None:
    """`22,80,T:1000-2000,U:-` as (protocol, first, last); None for anything else."""
    out, proto = [], ""
    for part in spec.replace(" ", "").split(","):
        m = re.fullmatch(r"(?:([TUS]):)?(?:(\d*)-(\d*)|(\d+))", part)
        if not m:
            return None
        proto = m.group(1) or proto
        if m.group(4):
            a = b = int(m.group(4))
        else:
            a, b = int(m.group(2) or 1), int(m.group(3) or 65535)
        if not 0 <= a <= b <= 65535:
            return None
        out.append((proto, a, b))
    return out


def _slices(ranges: list[tuple[str, int, int]], n: int) -> list[str]:
    total = sum(b - a + 1 for _, a, b in ranges)
    size = -(-total // n)
    out, part, room, last = [], [], size, ""
    for proto, a, b in ranges:
        while a <= b:
            end = min(b, a + room - 1)
            prefix = f"{proto}:" if proto != last else ""
            part.append(prefix + (str(a) if a == end else f"{a}-{end}"))
            last = proto
            room -= end - a + 1
            a = end + 1
            if not room:
                out.append(",".join(part))
                part, room, last = [], size, ""
    if part:
        out.append(",".join(part))
    return out


def _given(args: dict) -> list[str]:
    """`targets` and `target` together, as the ghost reads them."""
    out: dict[str, None] = {}
    for key in ("targets", "target"):
        value = args.get(key) or []
        if isinstance(value, str):
            value = re.split(r"[\s,]+", value.strip())
        out.update((str(v), None) for v in value if v)
    return list(out)


def _network(target: str):
    if "/" not in target:
        return None
    try:
        return ipaddress.ip_network(target, strict=False)
    except ValueError:
        return None


def _unfinished(target: str, done: set[str]) -> list[str]:
    """`target` less the hosts that finished; a network comes back as networks."""
    net = _network(target)
    if net is None:
        return [] if target.lower() in done else [target]
    hit = []
    for name in done:
        try:
            ip = ipaddress.ip_address(name)
        except ValueError:
            continue
        if ip.version == net.version and ip in net:
            hit.append(int(ip))
    if not hit:
        return [target]
    make = type(net.network_address)
    out, start = [], int(net.network_address)
    for i in [*sorted(hit), int(net.broadcast_address) + 1]:
        if i > start:
            out += map(str, ipaddress.summarize_address_range(make(start), make(i - 1)))
        start = i + 1
    return out


def narrow(args: dict, done: set[str]) -> list[dict]:
    """The args of the tasks that finish a timed-out one; [] when it cannot
    be cut any smaller."""
    given = _given(args)
    left = [u for t in given for u in _unfinished(t, done)]
    if not left:
        return []
    base = {k: v for k, v in args.items() if k != "target"}
    if left != given:
        return [{**base, "targets": left}]
    if len(left) > 1:
        half = len(left) // 2
        return [{**base, "targets": left[:half]}, {**base, "targets": left[half:]}]
    net = _network(left[0])
    if net is not None and net.num_addresses > SMALLEST_NET:
        return [{**base, "targets": [str(n)]} for n in net.subnets()]
    spec, extra = str(args.get("ports") or ""), str(args.get("extra") or "")
    if not spec and "-p-" in extra.split():
        spec = "-"
        base["extra"] = " ".join(x for x in extra.split() if x != "-p-")
    ranges = _ranges(spec) if spec else None
    if ranges is None or sum(b - a + 1 for _, a, b in ranges) <= SMALLEST_SLICE:
        return []
    return [{**base, "targets": left, "ports": p} for p in _slices(ranges, SLICES)]
