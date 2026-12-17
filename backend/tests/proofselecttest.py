"""Proof-method selection -- the routing the validation worker follows.

The roadmap's 2.1 test: a TLS finding routes to testssl; a web-param finding
routes to nuclei/replay; a credential finding keeps the EXPOSURE path. Pure --
no DB, no server.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from app import proofselect as P  # noqa: E402

ok = fail = 0


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


print("== transport crypto -> testssl (a Ghost task) ==")
for title, port in [
        ("SSL/TLS: POODLE (SSLv3) supported", 443),
        ("Weak cipher suites (RC4) accepted", 8443),
        ("TLS 1.0 / deprecated protocol enabled", 443),
        ("SWEET32: 64-bit block cipher (3DES)", 993),
        ("Self-signed certificate", 443)]:
    pl = P.choose(title=title, port=port)
    check(f"{title!r} -> testssl",
          pl.method == P.TESTSSL and pl.task_kind == "testssl", pl)

print("\n== a TLS-port finding whose wording is transport -> testssl ==")
pl = P.choose(title="Deprecated protocol in use", port=443, category="cipher")
check("port 443 + cipher wording -> testssl", pl.method == P.TESTSSL, pl)

print("\n== credential findings keep the EXPOSURE path ==")
for title, has_secret in [
        ("Hardcoded AWS access key in JS bundle", True),
        ("Exposed API key in response", False),
        ("Password disclosed in source map", False)]:
    pl = P.choose(title=title, has_secret=has_secret)
    check(f"{title!r} -> exposure",
          pl.method == P.EXPOSURE and pl.task_kind is None, pl)

print("\n== a bound secret wins even with web wording ==")
pl = P.choose(title="Reflected parameter value", has_secret=True)
check("has_secret -> exposure (never replay the key)",
      pl.method == P.EXPOSURE, pl)

print("\n== web-param findings route to nuclei / replay ==")
pl = P.choose(title="Reflected XSS in search parameter")
check("web-param, no capture -> nuclei",
      pl.method == P.NUCLEI and pl.task_kind is None, pl)
pl = P.choose(title="SQL injection in id parameter", has_request=True)
check("web-param WITH a captured request -> replay",
      pl.method == P.REPLAY and pl.task_kind is None, pl)

print("\n== testssl does not swallow an ordinary web finding ==")
pl = P.choose(title="Directory listing enabled", port=80)
check("plain web finding -> nuclei", pl.method == P.NUCLEI, pl)
# 'certificate' wording is TLS even off a TLS port; but a bare web finding on
# 443 without transport wording must NOT be forced to testssl.
pl = P.choose(title="Open redirect", port=443)
check("web finding on 443 w/o transport wording -> not testssl",
      pl.method != P.TESTSSL, pl)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
