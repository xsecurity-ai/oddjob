"""What a katana task is queued with.

Pure function, no server: `app.katanaargs.prepare` is what every path
that creates a katana task runs, so the defaults and the refusals are
asserted against it directly. That the paths call it is asserted by
agenttest/automationtest through the API.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from app import katanaargs, scopegate  # noqa: E402
from app.katanaargs import DEFAULTS, KatanaArgError, prepare  # noqa: E402

passed = failed = 0


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}" + (f" {got}" if got is not None else ""))
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" {got}" if got is not None else ""))


def refused(args):
    try:
        prepare("katana", args)
    except KatanaArgError as e:
        return str(e)
    return None


print("== defaults ==")
a = prepare("katana", {"targets": ["https://www.acme.example/"]})
for k, want in (("depth", 10), ("js_crawl", True), ("jsluice", True),
                ("form_extraction", True), ("tech_detect", True),
                ("knowledge_base", True)):
    check(f"{k} defaults to {want}", a.get(k) == want, a.get(k))
for k in ("form_fill", "validate_secrets", "headless"):
    check(f"{k} is recorded OFF", a.get(k) is False, a.get(k))
check("the URL cap bounds depth 10", a.get("max_urls") == 5000, a.get("max_urls"))
check("targets untouched", a["targets"] == ["https://www.acme.example/"])

print("\n== overrides win ==")
a = prepare("katana", {"targets": ["x"], "depth": 3, "js_crawl": False,
                       "form_fill": True, "headless": "hybrid"})
check("depth", a["depth"] == 3)
check("js_crawl", a["js_crawl"] is False)
check("form_fill on by request", a["form_fill"] is True)
check("headless hybrid", a["headless"] == "hybrid")
check("the caller's dict is not mutated",
      "jsluice" not in (src := {"targets": ["x"]}) and
      prepare("katana", src) is not src and "jsluice" not in src)

print("\n== other kinds untouched ==")
g = prepare("gobuster", {"targets": ["x"]})
check("gobuster gets no katana defaults", g == {"targets": ["x"]}, g)

print("\n== refusals ==")
check("field_scope dn (keyword match) is refused",
      "widen" in (refused({"field_scope": "dn"}) or ""))
check("a custom field_scope pattern is refused",
      refused({"field_scope": ".*"}) is not None)
check("rdn and fqdn are accepted",
      refused({"field_scope": "rdn"}) is None and
      refused({"field_scope": "FQDN"}) is None)
check("a bad scope regex is refused", refused({"scope": ["(open"]}) is not None)
check("scope must be a list", refused({"scope": "^https://"}) is not None)
check("form_fill must be a real boolean", refused({"form_fill": "yes"}) is not None)
check("depth must be positive", refused({"depth": 0}) is not None)
check("depth must be a number", refused({"depth": "10"}) is not None)
check("headless must be a known mode", refused({"headless": "maybe"}) is not None)
check("every default passes its own check", refused(dict(DEFAULTS)) is None)

print("\n== scope regexes are not mistaken for hosts ==")
hosts = scopegate.task_hosts({"targets": ["https://www.acme.example/"],
                              "scope": [r"^https://www\.acme\.example/app/"],
                              "out_of_scope": [r"https://www\.acme\.example/logout"]})
check("only the target is a host to check", hosts == ["https://www.acme.example/"],
      hosts)

print("\n== the engagement decides validate_secrets ==")
from types import SimpleNamespace as _NS  # noqa: E402

_on, _off = _NS(validate_secrets=True), _NS(validate_secrets=False)
check("ROE on + asked: permitted",
      katanaargs.prepare("katana", {"validate_secrets": True}, _on)
      ["validate_secrets"] is True)
try:
    katanaargs.prepare("katana", {"validate_secrets": True}, _off)
    check("ROE off + asked: refused", False)
except katanaargs.KatanaArgError as e:
    check("ROE off + asked: refused, naming the rules of engagement",
          "rules of engagement" in str(e), str(e))
check("ROE off + not asked: the crawl is still fine",
      katanaargs.prepare("katana", {}, _off)["validate_secrets"] is False)
check("a row with no such attribute is not permission",
      katanaargs.for_handover("katana", {"validate_secrets": True}, _NS())
      ["validate_secrets"] is False)

print(f"\n{passed} passed, {failed} failed")
_sys.exit(1 if failed else 0)
