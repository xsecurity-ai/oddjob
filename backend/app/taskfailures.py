"""Say what a pile of failed tasks has in common.

A failure text names the host, the address, the port, the Ghost and the time,
so ten thousand timeouts are ten thousand different strings. `reason` takes
those out, and `category` puts what is left under one of a few fixed words.
The words are ours and not the tool's, so they can be shown even where the
text itself is withheld.
"""
from __future__ import annotations

import re

#: Enough of a failure to know it by. The rest is usually scanner output.
READ = 600
SHOWN = 240

_STEPS = (
    (re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s\"'<>]+"), "<url>"),
    (re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?"),
     "<time>"),
    (re.compile(r"(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b"), "<id>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?::\d{1,5})?\b"), "<address>"),
    (re.compile(r"(?i)(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])"), "<address>"),
    (re.compile(r"(?i)(?<![\w./-])(?:[a-z0-9_-]{1,63}\.){1,10}[a-z]{2,24}(?::\d{1,5})?(?![\w-])"),
     "<host>"),
    (re.compile(r"(?<![\w/<])/[\w.@+-]{1,255}(?:/[\w.@+-]{0,255}){0,30}"), "<path>"),
    (re.compile(r"(?i)\b(?=[a-f]{0,40}\d)[0-9a-f]{12,64}\b"), "<id>"),
    (re.compile(r"\d+(?:\.\d+)?"), "<n>"),
    (re.compile(r"\s+"), " "),
)
#: What Oddjob adds to a failure it will not retry. It says how the task was
#: handled, not why it failed.
_ADDED = (" [not retryable; restart", " [<n> attempts; restart")

_CATEGORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("out of memory", ("oom", "killed for memory", "out of memory")),
    ("ghost stopped", ("stopped answering", "agent was killed", "the agent stopped",
                       "interrupted", "was deleted while", "the agent running it stopped",
                       "no holder")),
    ("refused by the rules", ("refused by this engagement", "out of scope", "not in scope")),
    ("tool missing", ("no runner", "executable file not found", "not installed",
                      "no such file or directory")),
    ("name did not resolve", ("no such host", "name resolution", "could not resolve",
                              "failed to resolve", "nxdomain", "servfail")),
    ("timed out", ("timed out", "timeout", "time limit", "deadline exceeded")),
    ("connection failed", ("connection refused", "connection reset", "unreachable",
                           "no route to host", "tls handshake", "certificate",
                           "broken pipe")),
    ("bad arguments", ("invalid", "unknown flag", "flag provided", "usage:", "unrecognized")),
    ("tool reported an error", ("exit status", "exit code", "exited with", "signal:")),
)


def category(error: str | None) -> str:
    """One of the fixed words above, or "other"."""
    said = (error or "").lower()
    if not said.strip():
        return "no reason given"
    return next((name for name, signs in _CATEGORIES if any(s in said for s in signs)), "other")


def ghost_names(names: list[str]) -> re.Pattern[str] | None:
    """Matches this engagement's Ghosts, longest first so `scan-10` is not
    read as `scan-1`. A name is what an operator typed, so it is matched whole."""
    known = sorted({n for n in names if n and len(n) > 2}, key=len, reverse=True)
    if not known:
        return None
    return re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, known)) + r")(?![\w-])")


def reason(error: str | None, ghosts: re.Pattern[str] | None = None) -> str:
    """The failure without the parts that differ from one task to the next."""
    said = (error or "").strip()
    if not said:
        return "no reason given"
    if ghosts:
        said = ghosts.sub("<ghost>", said)
    for pattern, stands_for in _STEPS:
        said = pattern.sub(stands_for, said)
    for added in _ADDED:
        said = said.partition(added)[0]
    return said[:SHOWN].strip()
