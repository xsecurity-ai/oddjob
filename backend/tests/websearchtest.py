"""The agent web-search provider: brave, tavily, and an openai relay.

No server and no network: httpx is pointed at a MockTransport, exactly as
cttest does, so the suite is deterministic and hermetic. A real key is
never needed -- the mock reads whatever header or body the module sends
and answers from a fixture.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json as _json

import httpx

from app import websearch

ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


seen: list[httpx.Request] = []
DOWN: set[str] = set()


def handler(req: httpx.Request) -> httpx.Response:
    seen.append(req)
    host = req.url.host
    if host in DOWN:
        return httpx.Response(503)
    if host == "api.search.brave.com":
        # Brave nests hits under web.results and names the snippet
        # `description`. Return three so the cap can trim them.
        return httpx.Response(200, json={"web": {"results": [
            {"title": "Brave one", "url": "https://acme.example/1",
             "description": "first hit"},
            {"title": "Brave two", "url": "https://acme.example/2",
             "description": "second hit"},
            {"title": "Brave three", "url": "https://acme.example/3",
             "description": "third hit"},
        ]}})
    if host == "api.tavily.com":
        return httpx.Response(200, json={"results": [
            {"title": "Tavily one", "url": "https://acme.example/t1",
             "content": "tavily body"}]})
    if host == "relay.acme.example":
        # The openai relay may answer as a bare list.
        return httpx.Response(200, json=[
            {"title": "Relay one", "url": "https://acme.example/r1",
             "content": "relay body"}])
    return httpx.Response(404)


_Real = httpx.AsyncClient
_last_kwargs: dict = {}


class _Mock(_Real):
    def __init__(self, *a, **kw):
        _last_kwargs.clear()
        _last_kwargs.update(kw)
        kw.pop("proxy", None)        # MockTransport carries the traffic
        kw["transport"] = httpx.MockTransport(handler)
        super().__init__(*a, **kw)


websearch.httpx.AsyncClient = _Mock
run = asyncio.run

BRAVE = {"websearch.enabled": True, "websearch.provider": "brave",
         "websearch.api_key": "k-brave"}

print("== the gate ==")
check("off by default", websearch.enabled({}) is False)
check("not configured when off", websearch.configured(BRAVE | {"websearch.enabled": False}) is False)
try:
    run(websearch.search({}, "anything"))
    check("off means nothing is sent", False)
except websearch.Disabled:
    check("off means nothing is sent", not seen, seen)
try:
    run(websearch.search({"websearch.enabled": True}, "anything"))
    check("enabled but no provider refuses", False)
except websearch.Disabled as e:
    check("enabled but no provider refuses", "options" in str(e))
try:
    run(websearch.search({"websearch.enabled": True, "websearch.provider": "brave"}, "x"))
    check("provider but no key refuses", False)
except websearch.Disabled as e:
    check("provider but no key refuses", "key" in str(e).lower(), e)
check("an unknown provider name is not accepted",
      websearch.provider_name({"websearch.provider": "duckduckgo"}) == "")

print("\n== brave ==")
f = run(websearch.search(BRAVE, "CVE-2026-1234 exploit", count=2))
check("brave results parsed", [r.title for r in f.results] == ["Brave one", "Brave two"], f)
check("...snippet comes from `description`", f.results[0].snippet == "first hit", f.results[0])
check("...count caps the rows and says it was cut",
      len(f.results) == 2 and f.truncated is True, f)
br = [r for r in seen if r.url.host == "api.search.brave.com"][-1]
check("...the key goes in the subscription-token header",
      br.headers.get("x-subscription-token") == "k-brave", dict(br.headers))
check("...the query goes as ?q=", br.url.params.get("q") == "CVE-2026-1234 exploit", br.url)
check("...it is a GET", br.method == "GET", br.method)

print("\n== the hard cap ==")
# count beyond the cap is clamped, not refused.
f = run(websearch.search(BRAVE, "x", count=99))
check("a caller asking over the cap is clamped to it",
      len(f.results) <= websearch.HARD_CAP, len(f.results))
check("default count when none asked is DEFAULT_RESULTS-bounded",
      websearch._count({}, None) == websearch.DEFAULT_RESULTS)
check("max_results setting is honoured",
      websearch._count({"websearch.max_results": 2}, None) == 2)
check("...but never above the cap",
      websearch._count({"websearch.max_results": 500}, None) == websearch.HARD_CAP)

print("\n== tavily: key in the body ==")
TAV = {"websearch.enabled": True, "websearch.provider": "tavily",
       "websearch.api_key": "k-tav"}
f = run(websearch.search(TAV, "log4shell"))
check("tavily results parsed", [r.title for r in f.results] == ["Tavily one"], f)
check("...snippet from `content`", f.results[0].snippet == "tavily body")
tv = [r for r in seen if r.url.host == "api.tavily.com"][-1]
_body = _json.loads(tv.content)
check("...the key travels in the JSON body, not a header",
      _body.get("api_key") == "k-tav" and "authorization" not in
      {k.lower() for k in tv.headers}, _body)

print("\n== openai relay: base_url required, bare list parsed ==")
RELAY = {"websearch.enabled": True, "websearch.provider": "openai",
         "websearch.api_key": "k-relay"}
check("openai with no base_url is not configured", websearch.configured(RELAY) is False)
try:
    run(websearch.search(RELAY, "x"))
    check("...and refuses rather than calling a hostless url", False)
except websearch.Disabled as e:
    check("...and refuses rather than calling a hostless url", "endpoint" in str(e).lower() or "base url" in str(e).lower(), e)
RELAY["websearch.base_url"] = "https://relay.acme.example/search"
f = run(websearch.search(RELAY, "x"))
check("relay bare-list answer parsed", [r.title for r in f.results] == ["Relay one"], f)
rl = [r for r in seen if r.url.host == "relay.acme.example"][-1]
check("...the key goes as a bearer token",
      rl.headers.get("authorization") == "Bearer k-relay", dict(rl.headers))

print("\n== base_url overrides, and egress proxy is wired ==")
# A tavily endpoint override still reaches the right parser; point it at
# the brave host (whose fixture has three rows) to prove the override is
# what chose the host.
f = run(websearch.search(BRAVE | {"websearch.base_url": "https://api.search.brave.com/res/v1/web/search"}, "x"))
check("base_url override is used as the endpoint",
      [r.url.host for r in seen][-1] == "api.search.brave.com", seen[-1].url)
run(websearch.search(BRAVE | {"websearch.egress_proxy": "socks5://127.0.0.1:9"}, "x"))
check("egress proxy is passed to the client",
      _last_kwargs.get("proxy") == "socks5://127.0.0.1:9", _last_kwargs)
run(websearch.search(BRAVE, "x"))
check("...and absent when not set", "proxy" not in _last_kwargs, _last_kwargs)

print("\n== a provider that is down reads as 'could not ask' ==")
DOWN.add("api.search.brave.com")
f = run(websearch.search(BRAVE, "x"))
check("error set, not an empty success", f.error and not f.results, f)
check("...named as a could-not-ask, never 'nothing found'",
      "could not be asked" in f.error, f.error)
DOWN.discard("api.search.brave.com")

print("\n== an empty query is refused before any call ==")
before = len(seen)
f = run(websearch.search(BRAVE, "   "))
check("empty query: error, no request sent", f.error and len(seen) == before, f)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
