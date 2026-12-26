"""What the model is allowed to have written.

A proof is a bash or python script run against a client's system, so the
reply is checked before it is stored, and a verdict that would keep a
finding off the books is read strictly. No server and no model: the whole
point is which strings are refused. What bounds a script when it runs is
the Ghost's sandbox (ghost/internal/tasks/pocsandbox_test.go).
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.agent.pocbuild import Rejected, judgement, parse  # noqa: E402

passed = failed = 0


def ck(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}")
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" {got}" if got is not None else ""))


def refused(text, **kw) -> str | None:
    try:
        parse(text, **kw)
        return None
    except Rejected as e:
        return str(e)


BASH = "#!/usr/bin/env bash\ncurl -s \"$POC_URL\" || exit 2\nexit 0\n"
PY = "#!/usr/bin/env python3\nraise SystemExit(2)\n"
TEMPLATE = "id: x\ninfo:\n  name: a\nhttp:\n  - method: GET\n"

print("== a script is accepted ==")
ck("bash, by its shebang", parse(BASH) == ("bash", BASH), parse(BASH))
ck("python, by its shebang", parse(PY)[0] == "python")
ck("a fence comes off and names the language",
   parse("```python\nraise SystemExit(2)\n```")[0] == "python")
ck("...and a thinking block",
   parse("<think>write it</think>\n" + BASH)[0] == "bash")

print("\n== anything else is not stored ==")
ck("a nuclei template", refused(TEMPLATE) is not None, refused(TEMPLATE))
ck("...fenced as bash too",
   refused("```bash\n" + TEMPLATE + "```") is not None)
ck("empty", refused("  \n ") is not None)
ck("prose", refused("I would check the login page.") is not None)
ck("cannot-prove keeps its reason",
   "needs the source" in (refused("cannot-prove: needs the source") or ""))
ck("python that does not compile",
   "syntax" in (refused("```python\ndef (:\n```") or ""))
ck("a credentialed proof that never reads the secret",
   "POC_SECRET" in (refused(BASH, carries_secret=True) or ""))

print("\n== only an unambiguous verdict is a false positive ==")
ck("the one that counts",
   judgement("VERDICT: false_positive\nREASON: 404 from the app")
   == (True, "404 from the app"))
for label, reply in (
        ("inconclusive", "VERDICT: inconclusive\nREASON: blocked"),
        ("nothing", ""),
        ("prose", "I think it is a false positive."),
        ("both", "VERDICT: inconclusive\nVERDICT: false_positive\nREASON: x"),
        ("echoed choices", "VERDICT: false_positive | inconclusive\nREASON: x"),
        ("only inside a thought",
         "<think>VERDICT: false_positive\n</think>\nREASON: unsure")):
    ck(f"{label} is not", judgement(reply)[0] is False, judgement(reply))

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
