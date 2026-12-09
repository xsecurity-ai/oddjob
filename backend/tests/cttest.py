"""Certificate Transparency sources: crt.sh, certspotter, and both.

No server and no network: httpx is pointed at a MockTransport.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio

import httpx

from app import ctlogs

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
    if host == "crt.sh":
        return httpx.Response(200, json=[
            {"name_value": "a.acme.example\n*.b.acme.example", "common_name": "acme.example"}])
    if host == "api.certspotter.com":
        after = req.url.params.get("after")
        if after is None:
            return httpx.Response(200, json=[
                {"id": "1", "dns_names": ["c.acme.example", "a.acme.example"]},
                {"id": "2", "dns_names": ["d.acme.example", "x@acme.example"]}])
        if after == "2":
            return httpx.Response(200, json=[{"id": "3", "dns_names": ["e.acme.example"]}])
        return httpx.Response(200, json=[])
    return httpx.Response(404)


_Real = httpx.AsyncClient


class _Mock(_Real):
    def __init__(self, *a, **kw):
        kw["transport"] = httpx.MockTransport(handler)
        super().__init__(*a, **kw)


ctlogs.httpx.AsyncClient = _Mock
run = asyncio.run

print("== choosing sources ==")
check("one name", [n for n, _ in ctlogs.sources({"ct.source": "crt.sh"})] == ["crt.sh"])
check("both, any case and spacing",
      [n for n, _ in ctlogs.sources({"ct.source": " crt.sh , CertSpotter"})] == ["crt.sh", "certspotter"])
check("an unknown name is ignored, not guessed",
      [n for n, _ in ctlogs.sources({"ct.source": "crt.sh,nope"})] == ["crt.sh"])
check("source_url keeps working", (ctlogs.source_url({"ct.source": "certspotter"}) or ("",))[0] == "certspotter")

print("\n== the gate ==")
try:
    run(ctlogs.lookup({"ct.source": "certspotter"}, "acme.example"))
    check("off means nothing is sent", False)
except ctlogs.Disabled:
    check("off means nothing is sent", not seen, seen)

print("\n== certspotter ==")
f = run(ctlogs.lookup({"ct.enabled": True, "ct.source": "certspotter",
                       "ct.certspotter_key": "k-123"}, "acme.example"))
check("pages are followed and names cleaned",
      f.names == ["a.acme.example", "c.acme.example", "d.acme.example", "e.acme.example"], f)
check("...junk counted, not kept", f.unusable == 1, f.unusable)
cs = [r for r in seen if r.url.host == "api.certspotter.com"]
check("...the key goes as a bearer token",
      all(r.headers.get("authorization") == "Bearer k-123" for r in cs) and cs, cs)
check("...subdomains asked for", all(r.url.params.get("include_subdomains") == "true" for r in cs))

print("\n== both ==")
f = run(ctlogs.lookup({"ct.enabled": True, "ct.source": "crt.sh,certspotter"}, "acme.example"))
check("merged, de-duplicated", f.names == ["a.acme.example", "acme.example", "b.acme.example",
                                           "c.acme.example", "d.acme.example", "e.acme.example"], f.names)
check("...no error", f.error is None and f.partial is None, f)
check("...source names both", f.source == "crt.sh+certspotter", f.source)

DOWN.add("api.certspotter.com")
f = run(ctlogs.lookup({"ct.enabled": True, "ct.source": "crt.sh,certspotter"}, "acme.example"))
check("one down: the other's names kept", "a.acme.example" in f.names and f.error is None, f)
check("...and the failure is said, not swallowed", "certspotter" in (f.partial or ""), f.partial)
DOWN.add("crt.sh")
f = run(ctlogs.lookup({"ct.enabled": True, "ct.source": "crt.sh,certspotter"}, "acme.example"))
check("both down: an error, not 'no certificates'", f.error and not f.names, f)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
