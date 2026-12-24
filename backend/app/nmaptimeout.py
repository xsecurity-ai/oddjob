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
from xml.parsers import expat

TCP_LIMIT = 22 * 60
UDP_LIMIT = 47 * 60
#: A slice this small that still runs out is the host, not the size of the job.
SMALLEST_SLICE = 4096
SLICES = 4
#: An untouched network this small is cut by port, not by address.
SMALLEST_NET = 16
TIMED_OUT = "timed out after"

_HOST_START = re.compile(r"<host[ >]")
_ROOT = re.compile(r"<nmaprun\b[^<>]*>")
_SCANINFO = re.compile(r"<scaninfo\b[^<>]*/>")
#: Flags whose next token is a value, not a target.
_TAKES_VALUE = frozenset((
    "--exclude", "--excludefile", "--dns-servers", "--script", "--script-args",
    "--source-port", "--proxies", "--proxy", "--stylesheet", "--script-args-file",
    "--script-help", "--datadir", "--servicedb", "--versiondb", "--resume",
    "--spoof-mac", "--data-string", "--interface",
    "--scan-delay", "--max-scan-delay", "--host-timeout", "--script-timeout",
    "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout", "--stats-every",
    "--min-rate", "--max-rate", "--max-retries", "--min-hostgroup", "--max-hostgroup",
    "--min-parallelism", "--max-parallelism", "--version-intensity", "--top-ports",
    "--port-ratio", "--exclude-ports", "--data", "--data-length", "--ttl", "--mtu",
    "--ip-options", "-p",
    "-D", "-S", "-g", "-e", "-b", "-sI", "-iL", "-oN", "-oX", "-oG", "-oA"))
_NAME = re.compile(r'<(?:address addr|hostname name)="([^"]+)"')


#: `-sU`, or U run together with other scan types (`-sSU`).
_UDP_FLAG = re.compile(r"(?:^|\s)-s[A-Za-z]*U")


def limit(args: dict) -> int:
    """Seconds one run gets. A task's own `timeout_seconds` wins."""
    own = args.get("timeout_seconds")
    if isinstance(own, (int, float)) and own > 0:
        return int(own)
    udp = args.get("technique") == "udp" or _UDP_FLAG.search(str(args.get("extra") or ""))
    return UDP_LIMIT if udp else TCP_LIMIT


def legs(args: dict) -> int:
    """How many runs the ghost makes of it: IPv6 literals get their own."""
    return len({":" in t and "://" not in t for t in _given(args)}) or 1


def _hosts(xml: str) -> list[str]:
    """Whole host records. One that another starts inside is unfinished: a
    cut-off IPv4 report has the IPv6 run's hosts appended to it."""
    starts = [m.start() for m in _HOST_START.finditer(xml)]
    out = []
    for i, j in zip(starts, [*starts[1:], len(xml)], strict=False):
        end = xml.find("</host>", i, j)
        if end >= 0:
            out.append(xml[i:end + len("</host>")])
    return out


def _well_formed(xml: str) -> bool:
    """A syntax check only: nothing is built, and a report that declares an
    entity is refused before it can be expanded."""
    def refuse(*_):
        raise ValueError("entity declared")

    parser = expat.ParserCreate()
    parser.EntityDeclHandler = refuse
    try:
        parser.Parse(xml, True)
    except (expat.ExpatError, ValueError):
        return False
    return True


def salvage(xml: str) -> tuple[str, set[str]]:
    """The finished hosts of a cut-off report, closed so it parses. -> (xml, names)

    ("", set()) when no host got that far.
    """
    hosts = _hosts(xml or "")
    if not hosts:
        return "", set()
    # Only whole elements go in the header: the cut can fall inside a
    # `<hosthint>`, and a later run's finished host would follow the stump.
    root = _ROOT.search(xml)
    head = "\n".join([root.group(0) if root else "<nmaprun>", *_SCANINFO.findall(xml)])
    out = head + "\n" + "\n".join(hosts) + "\n</nmaprun>\n"
    if not _well_formed(out):
        return "", set()
    names = {n.lower() for h in hosts for n in _NAME.findall(h)}
    return out, names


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
        # Trimmed as the ghost trims them.
        out.update((t, None) for t in (str(v).strip() for v in value if v) if t)
    return list(out)


def _network(target: str):
    if "/" not in target:
        return None
    try:
        return ipaddress.ip_network(target, strict=False)
    except ValueError:
        return None


def _key(name: str) -> str:
    """One spelling per host: `[2001:0DB8::1]` is `2001:db8::1`."""
    try:
        return str(ipaddress.ip_address(name.strip("[]")))
    except ValueError:
        return name.lower()


def _unfinished(target: str, done: set[str]) -> list[str]:
    """`target` less the hosts that finished; a network comes back as networks."""
    net = _network(target)
    if net is None:
        return [] if _key(target) in done else [target]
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


def _ports_in_extra(extra: str) -> tuple[str, str]:
    """A `-p` given among the extra flags. -> (its port list, the other flags)"""
    spec, rest, tokens = "", [], iter(extra.split())
    for token in tokens:
        if token == "-p":
            spec = next(tokens, "")
        elif token.startswith("-p"):
            spec = token[2:]
        else:
            rest.append(token)
    return spec, " ".join(rest)


def _targets_in_extra(extra: str) -> tuple[list[str], str]:
    """Bare targets among the extra flags; nmap takes them anywhere.
    -> (targets, the other tokens)"""
    from .scopegate import targetish

    found, rest, before = [], [], ""
    for token in extra.split():
        # nmap reads `-script` as `--script` (getopt_long_only).
        flag = "-" + before if len(before) > 2 and before[:1] == "-" != before[1] else before
        if not (before in _TAKES_VALUE or flag in _TAKES_VALUE) and targetish(token):
            found.append(token)
        else:
            rest.append(token)
        before = token
    return found, " ".join(rest)


def narrow(args: dict, done: set[str]) -> list[dict]:
    """The args of the tasks that finish a timed-out one; [] when it cannot
    be cut any smaller."""
    given = _given(args)
    if args.get("extra"):
        more, extra = _targets_in_extra(str(args["extra"]))
        if more:
            given = list(dict.fromkeys([*given, *more]))
            args = {**args, "targets": given, "extra": extra}
    keys = {_key(d) for d in done}
    left = [u for t in given for u in _unfinished(t, keys)]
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
    spec = str(args.get("ports") or "")
    if not spec:
        spec, base["extra"] = _ports_in_extra(str(args.get("extra") or ""))
    ranges = _ranges(spec) if spec else None
    if ranges is None or sum(b - a + 1 for _, a, b in ranges) <= SMALLEST_SLICE:
        return []
    return [{**base, "targets": left, "ports": p} for p in _slices(ranges, SLICES)]
