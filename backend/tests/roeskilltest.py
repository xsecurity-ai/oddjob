"""Per-skill RoE tiers — the gate that bounds how a skill may be driven.

The roadmap's 4.1 test: an `operator-go` skill never auto-queues a Ghost
task. Proved on the pure gate the orchestrator must consult: `recon` may run
automatically, `active` waits for the plan-confirm, `operator-go` (and any
unset or unknown tier) is drafted for a person. No DB, no server.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from app import roe, skills  # noqa: E402

ok = fail = 0


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


print("== each tier maps to its gate ==")
check("recon -> auto", roe.skill_gate("recon") == "auto")
check("active -> confirm", roe.skill_gate("active") == "confirm")
check("operator-go -> operator", roe.skill_gate("operator-go") == "operator")

print("\n== only recon may auto-queue ==")
check("recon may auto-queue", roe.may_autoqueue("recon") is True)
check("active may NOT auto-queue", roe.may_autoqueue("active") is False)
check("operator-go may NEVER auto-queue",
      roe.may_autoqueue("operator-go") is False)

print("\n== an unset or unknown tier is treated as operator-go ==")
for bad in (None, "", "  ", "RECON", "aggressive", "destroy-everything"):
    check(f"{bad!r} -> operator (strictest)", roe.skill_gate(bad) == "operator")
    check(f"{bad!r} never auto-queues", roe.may_autoqueue(bad) is False)

print("\n== the gate covers every tier the skill loader accepts ==")
# If skills.ROE_TIERS grows a value roe.py does not map, that value would
# silently fall through to 'operator'. That is SAFE (strictest), but it
# should be a deliberate choice, so assert the two stay in step.
check("roe maps every skills.ROE_TIER",
      all(t in roe.SKILL_TIER_GATE for t in skills.ROE_TIERS),
      sorted(set(skills.ROE_TIERS) - set(roe.SKILL_TIER_GATE)))

print("\n== an operator-go skill's tasks are never auto-queued ==")
# A skill as the loader would produce it; the orchestrator's queue decision
# is exactly roe.may_autoqueue(skill.roe_tier).
opgo = skills.Skill(slug="exposed-admin-panel", name="x", description="x",
                    body="x", roe_tier="operator-go",
                    ghost_tasks=["nuclei", "testssl"])
check("operator-go skill: no task is eligible to auto-queue",
      roe.may_autoqueue(opgo.roe_tier) is False)
recon = skills.Skill(slug="weak-tls", name="x", description="x", body="x",
                     roe_tier="recon", ghost_tasks=["testssl"])
check("a recon skill IS eligible", roe.may_autoqueue(recon.roe_tier) is True)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
