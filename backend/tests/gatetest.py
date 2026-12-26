#!/usr/bin/env python3
"""The approval-gate matcher, asserted directly.

No server, no database: `app.agent.gate`'s matcher is a pure function, so
the corners that matter -- argv-prefix exactness, flags ignored, a
compound command never matching, a malformed rule inert -- are checked
against the function itself. That the chokepoint and the endpoints call
it is asserted by approvaltest through the real path.

*.acme.example only.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from app.agent import gate as g  # noqa: E402

passed = failed = 0


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}")
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f"  got={got!r}" if got is not None else ""))


def matches(ptype, pattern, tool, args):
    rendered, commands = g.call_subjects(tool, args)
    return g.rule_matches(ptype, pattern, rendered, commands)


print("== call_subjects: rendered + command candidates ==")
rendered, commands = g.call_subjects(
    "task_ghost", {"kind": "shell", "command": "nmap -sV host.acme.example"})
check("rendered carries the tool name", rendered.startswith("task_ghost "),
      rendered)
check("rendered is stable sorted JSON (kind before command)",
      '"command"' in rendered and '"kind"' in rendered
      and rendered.index('"command"') < rendered.index('"kind"'), rendered)
check("the command value is its own candidate",
      "nmap -sV host.acme.example" in commands, commands)
check("command_for_record is the fullest simple command",
      g.command_for_record(commands) == "shell nmap -sV host.acme.example",
      g.command_for_record(commands))
check("no string args -> no command candidates",
      g.call_subjects("x", {"n": 5, "ok": True})[1] == [],
      g.call_subjects("x", {"n": 5})[1])

print("\n== argv_prefix: exactness ==")
check("bare program matches, flags and args after it ignored",
      matches("argv_prefix", '["nmap"]', "x", {"cmd": "nmap -p- -sS host.acme.example"}))
check("a different program does NOT match",
      not matches("argv_prefix", '["nmap"]', "x", {"cmd": "masscan host.acme.example"}))
check("a two-token prefix matches exactly",
      matches("argv_prefix", '["git", "push"]', "x", {"cmd": "git push origin main"}))
check("the same first token, different second, does NOT match",
      not matches("argv_prefix", '["git", "push"]', "x", {"cmd": "git pull origin"}))
check("the rule is a PREFIX, not a suffix: a later token does not count",
      not matches("argv_prefix", '["push"]', "x", {"cmd": "git push origin"}))
check("flags before the program's args are ignored, not matched as tokens",
      matches("argv_prefix", '["tar"]', "x", {"cmd": "tar -xzf a.tgz"}))
check("a flag is never the matched token",
      not matches("argv_prefix", '["-rf"]', "x", {"cmd": "rm -rf /tmp/x"}))
check("the command found among several string args (kind beside command)",
      matches("argv_prefix", '["nmap"]', "task_ghost",
              {"kind": "shell", "command": "nmap -sV host.acme.example"}))

print("\n== argv_prefix: compound commands never match ==")
for bad, why in (("nmap host.acme.example | tee out", "pipe"),
                 ("nmap host.acme.example; whoami", "separator"),
                 ("nmap host.acme.example && id", "and-list"),
                 ("nmap $(hostname)", "command substitution"),
                 ("nmap `hostname`", "backtick substitution"),
                 ("nmap host.acme.example > out.txt", "redirection"),
                 ("(nmap host.acme.example)", "subshell")):
    check(f"a {why} is not a simple command, so argv does not match",
          not matches("argv_prefix", '["nmap"]', "x", {"cmd": bad}), bad)

print("\n== argv_prefix: malformed rules are inert ==")
check("not JSON -> no match", not matches("argv_prefix", "nmap", "x", {"cmd": "nmap x"}))
check("not a list -> no match",
      not matches("argv_prefix", '{"a": 1}', "x", {"cmd": "nmap x"}))
check("empty array -> no match", not matches("argv_prefix", "[]", "x", {"cmd": "nmap x"}))
check("over 8 tokens -> no match",
      not matches("argv_prefix", '["a","b","c","d","e","f","g","h","i"]',
                  "x", {"cmd": "a b c d e f g h i"}))
check("a non-string token -> no match",
      not matches("argv_prefix", '["nmap", 2]', "x", {"cmd": "nmap x"}))

print("\n== string and regex match the RENDERED call ==")
check("a literal substring of the rendered call matches",
      matches("string", "task_ghost", "task_ghost", {"kind": "shell"}))
check("a substring of an argument value matches",
      matches("string", "nmap", "x", {"cmd": "run nmap now"}))
check("an absent literal does not match",
      not matches("string", "curl", "x", {"cmd": "nmap host.acme.example"}))
check("a regex searches the rendered call",
      matches("regex", r"nmap [^ ]*acme", "x", {"cmd": "nmap host.acme.example"}))
check("an uncompilable regex is inert, not an error",
      not matches("regex", "([", "x", {"cmd": "nmap x"}))

print("\n== subject_key: stable, and scoped to the thread ==")
r, _ = g.call_subjects("t", {"a": "b"})
check("same thread + same call -> same key",
      g.subject_key(7, "t", r) == g.subject_key(7, "t", r))
check("a different thread -> a different key",
      g.subject_key(7, "t", r) != g.subject_key(8, "t", r))
check("a different tool -> a different key",
      g.subject_key(7, "t", r) != g.subject_key(7, "u", r))

print(f"\n{passed} passed, {failed} failed")
_sys.exit(1 if failed else 0)
