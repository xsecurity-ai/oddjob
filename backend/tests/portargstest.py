"""A port scan's `ports` argument: merged, sorted, and refused when it is
not a port list.

No server, no database -- `app.portargs` is a pure function, and the
case that motivated it is reproduced verbatim below: a list with two
repeated ports and scanner flags pasted on the end, which nmap refused
on every agent it reached.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.portargs import PortArgError, normalise, prepare  # noqa: E402

passed = failed = 0


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}" + (f" {got}" if got is not None else ""))
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" {got}" if got is not None else ""))


def refuses(spec, kind="nmap"):
    try:
        normalise(spec, kind)
    except PortArgError as e:
        return str(e)
    return None


print("== duplicates are merged, not passed to nmap")
dup = "80,443,8080,8443,4202,4201,4200,4103,4102,4101,465,4000,4003,4002,4001,4000,465"
got = normalise(dup)
check("the observed list comes back once each, merged",
      got == "80,443,465,4000-4003,4101-4103,4200-4202,8080,8443", got)
check("overlapping ranges collapse", normalise("1-100,50-200,201") == "1-201",
      normalise("1-100,50-200,201"))
check("whitespace after commas is fine", normalise(" 22 , 80 ,443 ") == "22,80,443")
check("reversed range is put the right way round", normalise("90-80") == "80-90")
check("`-` means every port", normalise("-") == "1-65535")

print("== flags in the port list are refused, with a reason")
why = refuses(dup + " -O -A")
check("the observed string is refused", why is not None, why)
check("...and the message points at `extra`", why is not None and "extra" in why)
check("a service name is refused", refuses("http,443") is not None)
check("a bare word is refused", refuses("top1000") is not None)
check("a semicolon is refused", refuses("80;id") is not None)
check("port 0 is refused", refuses("0") is not None)
check("port 65536 is refused", refuses("65536") is not None)

print("== protocol prefixes")
check("nmap: prefix is sticky, written once per protocol",
      normalise("T:80,443,U:53,161,T:22") == "T:22,80,443,U:53,161",
      normalise("T:80,443,U:53,161,T:22"))
check("masscan: each UDP port carries its own prefix",
      normalise("80,U:53,161", "masscan") == "80,U:53,U:161",
      normalise("80,U:53,161", "masscan"))
check("TCP-only stays unprefixed", normalise("T:80,T:80") == "80")

print("== prepare(): which kinds, and what it leaves alone")
check("nmap ports normalised",
      prepare("nmap", {"ports": "443,80,80", "targets": ["a.acme.example"]})
      == {"ports": "80,443", "targets": ["a.acme.example"]})
check("masscan ports normalised",
      prepare("masscan", {"ports": "443,443"})["ports"] == "443")
check("a list of ints is joined", prepare("nmap", {"ports": [443, 80, 443]})["ports"] == "80,443")
check("an empty ports is dropped, not sent as `-p ''`",
      "ports" not in prepare("nmap", {"ports": "  "}))
check("a replay is untouched", prepare("replay", {"ports": "junk"}) == {"ports": "junk"})
check("no ports, no change", prepare("nmap", {"targets": ["x"]}) == {"targets": ["x"]})
orig = {"ports": "80,80"}
prepare("nmap", orig)
check("the caller's dict is not modified", orig == {"ports": "80,80"})
try:
    prepare("nmap", {"ports": "80 -O"})
    check("prepare raises on flags", False)
except PortArgError:
    check("prepare raises on flags", True)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
