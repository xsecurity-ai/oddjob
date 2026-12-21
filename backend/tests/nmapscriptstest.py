"""An nmap task's `scripts` mode (#558): checked, normalised, and refused
when it contradicts the rest of the task.

No server, no database -- `app.nmapscripts` is a pure function. The
end-to-end half (a refused combination returns 422 on every creation
route and queues nothing) is in agenttest.py, beside the port-list
refusals it sits next to in `_prepare_args`.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.nmapscripts import (  # noqa: E402
    DEFAULT,
    MODES,
    NmapScriptsError,
    enables_scripts,
    mode_of,
    prepare,
)

passed = failed = 0


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}" + (f" {got}" if got is not None else ""))
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" {got}" if got is not None else ""))


def refusal(args, kind="nmap"):
    try:
        prepare(kind, args)
    except NmapScriptsError as e:
        return str(e)
    return None


print("== the modes")
check("three modes, curated first and the default",
      MODES == ("curated", "none", "banner") and DEFAULT == "curated")
check("no `scripts` is curated", mode_of({}) == "curated")
check("blank is curated", mode_of({"scripts": "  "}) == "curated")
check("case and whitespace are forgiven", mode_of({"scripts": " BANNER "}) == "banner")
check("the stored value is normalised",
      prepare("nmap", {"scripts": " None "})["scripts"] == "none")
check("an unknown mode is refused, not read as curated",
      refusal({"scripts": "vuln"}) is not None)
check("a non-string mode is refused", refusal({"scripts": True}) is not None)
check("absent stays absent: old tasks read exactly as before",
      "scripts" not in prepare("nmap", {"targets": ["h"]}))

print("== contradictions are refused in none and banner")
for mode in ("none", "banner"):
    for agg in (True, "true", "1", 1):
        check(f"{mode} + aggressive={agg!r}",
              refusal({"scripts": mode, "aggressive": agg}) is not None)
    check(f"{mode} + aggressive=False is fine",
          refusal({"scripts": mode, "aggressive": False}) is None)
    for extra in ("--script vuln", "--script=vuln", "-script vuln",
                  "-script=default", "-sC", "-sCV", "-sVC", "-sSCV", "-A",
                  "-Pn -T4 -sC", ["-Pn", "--script", "x"]):
        check(f"{mode} + extra {extra!r}",
              refusal({"scripts": mode, "extra": extra}) is not None)
    for extra in ("-Pn", "-O", "-Pn -O --version-all", "--script-args x=y",
                  "-sV", "-T4"):
        check(f"{mode} + harmless extra {extra!r} passes",
              refusal({"scripts": mode, "extra": extra}) is None)

print("== curated keeps today's behaviour")
check("curated + aggressive", refusal({"scripts": "curated", "aggressive": True}) is None)
check("curated + own --script", refusal({"extra": "--script ssl-cert"}) is None)
check("curated + -sC", refusal({"extra": "-sC"}) is None)

print("== other kinds are untouched")
check("masscan ignores `scripts`",
      prepare("masscan", {"scripts": "bogus", "aggressive": True})
      == {"scripts": "bogus", "aggressive": True})

print("== enables_scripts agrees with the agent's enablesScripts")
for tok in ("-sC", "-sCV", "-sSCV", "-A", "--script", "--script=x",
            "-script", "-script=x"):
    check(f"{tok} enables scripts", enables_scripts(tok))
for tok in ("-sV", "-sS", "-Pn", "--script-args", "--script-args=x",
            "-O", "--scan-delay", "-sU", "script"):
    check(f"{tok} does not", not enables_scripts(tok))

# The automation profiles go through the same prepare() and would be
# skipped if refused; automationtest.py asserts they still queue (TCP
# and the UDP pass), which is the end-to-end form of this check. Not
# imported here: app.automation needs a database URL at import.
check("the standing-order arg sets as automation builds them pass",
      all(refusal(a) is None for a in (
          {"profile": "quick", "aggressive": True},
          {"ports": "1-65535", "aggressive": True},
          {"technique": "udp"})))

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
