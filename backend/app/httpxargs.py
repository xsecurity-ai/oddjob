"""The httpx flags a Ghost accepts in a task's `extra`.

httpx is linked into the Ghost, which sets its options itself
(`applyHTTPXExtra` in ghost/internal/tasks/httpx.go). A flag it does not know
fails the task there, minutes later and for every host in it. The same list
here refuses it while the person or agent who wrote it is still looking.
tests/test_httpx_flags.py holds the two together.
"""
from __future__ import annotations

KIND = "httpx"

#: Flags followed by a value.
WITH_VALUE = frozenset({
    "p", "ports", "path", "paths", "x", "mc", "match-code", "fc", "filter-code",
    "ml", "match-length", "fl", "filter-length", "ms", "match-string",
    "fs", "filter-string", "mr", "match-regex", "fe", "filter-regex",
    "er", "extract-regex", "ep", "extract-preset", "hash", "t", "threads",
    "rl", "rate-limit", "timeout", "retries", "maxr", "max-redirects",
    "maxhr", "max-host-error", "sni", "sni-name"})
#: Flags that stand alone. The first group is on anyway.
ALONE = frozenset({
    "json", "j", "jsonl", "irr", "include-response", "silent", "duc",
    "disable-update-check", "cname", "td", "tech-detect", "title", "sc",
    "status-code", "cl", "content-length", "ct", "content-type", "server",
    "web-server", "ip", "cdn", "rt", "response-time", "lc", "line-count", "wc",
    "word-count", "method", "location", "tls-grab", "favicon", "jarm", "nc",
    "no-color", "include-chain", "efqdn", "extract-fqdn", "cpe", "wp",
    "wordpress", "ws", "websocket", "fhr", "follow-host-redirects", "http2",
    "probe", "irh", "include-response-header", "v", "verbose", "stats",
    "no-stdin", "s", "stream",
    "fr", "follow-redirects", "ldp", "leave-default-ports", "nf", "no-fallback",
    "nfs", "no-fallback-scheme", "pa", "probe-all-ips", "vhost", "pipeline",
    "tls-probe", "csp-probe", "asn"})

#: What to use instead, for the refused flags people send most.
INSTEAD = {
    **dict.fromkeys(("H", "header"), "send headers in the task's `headers`"),
    **dict.fromkeys(("l", "list", "u", "target"), "the task's `targets` are the list"),
    **dict.fromkeys(("o", "output", "oa", "sr", "srd", "store-response"),
                    "the task's result is the output"),
    **dict.fromkeys(("ss", "screenshot"), "queue a screenshot task"),
    **dict.fromkeys(("proxy", "http-proxy", "random-agent"),
                    "the project decides how its traffic is sent"),
}


class HttpxArgError(ValueError):
    """The task would fail on the Ghost."""


def prepare(kind: str, args: dict | None) -> dict:
    args = dict(args or {})
    extra = args.get("extra")
    if kind != KIND or not isinstance(extra, str):
        return args
    words = iter(extra.split())
    for word in words:
        name, eq, _ = word.lstrip("-").partition("=")
        if name in WITH_VALUE:
            if not eq and next(words, None) is None:
                raise HttpxArgError(f"httpx {word} needs a value")
        elif name not in ALONE:
            why = INSTEAD.get(name)
            raise HttpxArgError(
                f"a Ghost's httpx has no flag {word!r}" + (f": {why}" if why else
                "; docs/ghost-tools.md lists the ones it takes"))
    return args
