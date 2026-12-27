"""Skills: the loader/validator and the shipped skill tree.

No server and no database: `app.skills` is a pure parser over text, so the
suite asserts against the functions directly. Two jobs: every skill in
`backend/skills/` parses (the existing usage guides AND the new technique
skills), and a malformed skill is rejected with the offending field named.
"""
import pathlib as _pathlib
import sys as _sys
import tempfile

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from app import skills

ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def rejects(label, slug, text, needle=""):
    try:
        skills.parse(slug, text)
        check(label, False, "accepted a skill it should have rejected")
    except skills.SkillRejected as e:
        check(label, (needle in str(e)) if needle else True, str(e))


TECHNIQUE = {"weak-tls", "leaked-api-key-validation", "exposed-admin-panel"}
USAGE = {"oddjob-reports", "oddjob-software"}

GOOD = """---
name: Example
description: A well-formed technique skill.
triggers:
  - port:443
  - fingerprint:tls
roe_tier: recon
ghost_tasks:
  - testssl
version: "1.0.0"
---

# Example

## Identify
Body text.
"""

# A usage guide carries only name + description -- no triggers, no tier.
USAGE_GUIDE = """---
name: how-to
description: A product-usage guide, not a technique.
---

# How to

Body.
"""

print("== the shipped skill tree ==")
tree = skills.load_all()
slugs = {s.slug for s in tree}
check("the existing usage guides still load", slugs >= USAGE, sorted(slugs))
check("the new technique skills load", slugs >= TECHNIQUE, sorted(slugs))
check("every skill has a non-empty body", all(s.body.strip() for s in tree))
by = {s.slug: s for s in tree}
check("usage guides carry no roe_tier",
      all(by[u].roe_tier is None for u in USAGE), [(u, by[u].roe_tier) for u in USAGE])
check("technique skills set a valid roe_tier",
      all(by[t].roe_tier in skills.ROE_TIERS for t in TECHNIQUE),
      [(t, by[t].roe_tier) for t in TECHNIQUE])
check("technique skills carry triggers", all(by[t].triggers for t in TECHNIQUE))

print("\n== a well-formed skill parses both shapes ==")
s = skills.parse("example", GOOD)
check("technique: name/tier/triggers parse",
      s.name == "Example" and s.roe_tier == "recon"
      and s.triggers == ["port:443", "fingerprint:tls"], s)
check("technique: ghost_tasks parse", s.ghost_tasks == ["testssl"], s.ghost_tasks)
check("body kept, front-matter stripped",
      s.body.startswith("# Example") and "roe_tier" not in s.body, s.body[:40])
g = skills.parse("how-to", USAGE_GUIDE)
check("usage guide: no triggers, no tier, still valid",
      g.triggers == [] and g.roe_tier is None and g.body.startswith("# How to"), g)

print("\n== malformed skills are rejected, by field ==")
rejects("no front-matter header", "x", "# just a body", "front-matter")
rejects("header not closed", "x", "---\nname: X\n(no close)\n", "not closed")
rejects("unknown field named", "x", GOOD.replace("version:", "verison:"), "verison")
rejects("missing required name", "x",
        "---\ndescription: d\n---\n\nbody", "name")
rejects("missing required description", "x",
        "---\nname: X\n---\n\nbody", "description")
rejects("bad roe_tier (present but invalid)", "x",
        GOOD.replace("roe_tier: recon", "roe_tier: yolo"), "roe_tier")
rejects("triggers present but not a list", "x",
        GOOD.replace("triggers:\n  - port:443\n  - fingerprint:tls", "triggers: nope"),
        "triggers")
rejects("empty body", "x",
        "---\nname: X\ndescription: d\n---\n\n   ", "body")

print("\n== the shipped skills are read once ==")
with tempfile.TemporaryDirectory() as _d:
    _f = _pathlib.Path(_d) / "one" / "SKILL.md"
    _f.parent.mkdir()
    _f.write_text("---\nname: One\ndescription: First.\n---\n\n# One\n\nBody.\n")
    _a = skills.load_all(_pathlib.Path(_d))
    check("a second load does not parse again",
          skills.load_all(_pathlib.Path(_d))[0] is _a[0])
    _a.clear()
    check("emptying one caller's list leaves the next one's",
          len(skills.load_all(_pathlib.Path(_d))) == 1)
    _f.write_text("---\nname: Changed\ndescription: Second.\n---\n\n# One\n\nBody.\n")
    check("a changed file is read again",
          skills.load_all(_pathlib.Path(_d))[0].name == "Changed")

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
