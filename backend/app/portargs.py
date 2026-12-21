"""The `ports` argument of a port-scanning task, checked and normalised.

Applied wherever a task is created -- the Ghost page, the bulk/Enumerate
path, the assistant and the automation policies -- through the same two
hooks katana's defaults use (`routers.agents._prepare_args` and
`automation`), so a hand-queued scan and a policy-queued one cannot
differ.

Why this exists. A batch of 232 nmap tasks was queued with

    80,443,8080,8443,4202,4201,4200,4103,4102,4101,465,4000,4003,4002,4001,4000,465 -O -A

and every one failed on the agent with nmap's "Duplicate port number(s)
specified", three or four attempts each, leaving the whole project
without a version scan. Two things were wrong with that string and the
server accepted both:

  * The same port twice. nmap refuses the whole scan rather than
    ignoring the repeat, so a list assembled from several sources --
    "the usual web ports" plus "what port_summary says is open" --
    fails outright the moment the sources overlap. Merging is always
    correct: a port list is a set.
  * Flags inside the port list. ` -O -A` arrived as part of `ports`.
    The agent passes `-p <ports>` as ONE argv element, so it did not
    become extra nmap flags -- nmap read it as a malformed port list --
    but the operator plainly meant flags, and got a scan that could
    never run instead of being told. Flags belong in `extra`, where
    they are visible as flags; this refuses them here with a message
    that says so.

The grammar accepted is nmap's: comma-separated ports and ranges, an
optional protocol prefix (`T:`, `U:`, `S:`) that applies to everything
after it until the next prefix, and `-` meaning every port. Service
names and `[...]` ranges are nmap features nobody here uses, and
accepting them would mean accepting arbitrary words, which is the hole
this closes -- so they are refused, with the reason.
"""
from __future__ import annotations

import re

from .portcoverage import merge

#: Task kinds whose `ports` argument goes to a port scanner. Everything
#: else is left alone: a replay's `port` is one number and a different
#: argument altogether.
PORT_KINDS = frozenset({"nmap", "masscan", "portscan"})

_PREFIX = re.compile(r"^([TUS]):(.*)$", re.IGNORECASE)
_RANGE = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")

#: Order the protocols are written back in. TCP first and unprefixed
#: when it is the only one, which is what nearly every task carries and
#: what the coverage records already store.
_ORDER = ("T", "U", "S")


class PortArgError(ValueError):
    """The `ports` argument is not a port list. Shown to the operator."""


def normalise(spec: str, kind: str = "nmap") -> str:
    """`spec` as a de-duplicated, merged, sorted port list.

    Raises PortArgError naming the first fragment that is not a port or
    a range, so the operator sees what to fix rather than a generic 422.
    """
    raw = (spec or "").strip()
    if not raw:
        return ""
    by_proto: dict[str, list[tuple[int, int]]] = {}
    proto = "T"
    for frag in raw.split(","):
        tok = frag.strip()
        if not tok:
            continue
        m = _PREFIX.match(tok)
        if m:
            proto = m.group(1).upper()
            tok = m.group(2).strip()
            if not tok:
                continue
        if tok == "-":
            # nmap's "every port". Spelled out so the coverage records,
            # which parse ranges, read it the same way the scanner does.
            by_proto.setdefault(proto, []).append((1, 65535))
            continue
        r = _RANGE.match(tok)
        if r is None:
            hint = ""
            if " -" in tok or tok.startswith("-"):
                hint = (" -- that looks like a scanner flag; flags go in "
                        "the `extra` argument, not in `ports`")
            raise PortArgError(
                f"`ports` must be ports and ranges such as "
                f"80,443,8000-8100; {tok!r} is not one{hint}")
        lo = int(r.group(1))
        hi = int(r.group(2)) if r.group(2) else lo
        if lo > hi:
            lo, hi = hi, lo
        if lo < 1 or hi > 65535:
            raise PortArgError(f"port {tok!r} is outside 1-65535")
        by_proto.setdefault(proto, []).append((lo, hi))

    def fmt(ranges: list[tuple[int, int]]) -> list[str]:
        return [f"{lo}" if lo == hi else f"{lo}-{hi}" for lo, hi in merge(ranges)]

    protos = [p for p in _ORDER if p in by_proto]
    if protos == ["T"]:
        return ",".join(fmt(by_proto["T"]))
    out: list[str] = []
    for p in protos:
        toks = fmt(by_proto[p])
        if kind == "nmap":
            # nmap's prefix is sticky: `T:80,443,U:53` puts 443 on TCP.
            out.append(f"{p}:" + ",".join(toks))
        else:
            # masscan reads the prefix per port and treats a bare
            # number as TCP, so each non-TCP port carries its own.
            out.extend(toks if p == "T" else [f"{p}:{t}" for t in toks])
    return ",".join(out)


def prepare(kind: str, args: dict | None) -> dict:
    """`args` with `ports` normalised, for the kinds that scan ports.

    Returns a copy; the caller's dict is not changed. A `ports` that is
    not a string (a list of ints from a script) is joined first rather
    than refused -- it is unambiguous.
    """
    out = dict(args or {})
    if kind not in PORT_KINDS or "ports" not in out:
        return out
    val = out["ports"]
    if isinstance(val, (list, tuple)):
        val = ",".join(str(v) for v in val)
    if val is None:
        out.pop("ports")
        return out
    if not isinstance(val, (str, int)):
        raise PortArgError("`ports` must be a string such as 80,443,8000-8100")
    spec = normalise(str(val), kind)
    if spec:
        out["ports"] = spec
    else:
        out.pop("ports")
    return out
