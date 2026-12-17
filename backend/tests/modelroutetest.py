"""Per-task model routing (app/agent/modelroute.py) — pure, no DB.

route() returns a task's configured model override and falls back to the
resolved default for an unknown task, an unset override, or a blank one, so a
worker is never left without a model and a task nobody configured is never
redirected. The settings_spec carries one override key per task.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.agent import modelroute  # noqa: E402

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


DEFAULT = "claude-sonnet-5-5"

print("== a configured override wins ==")
cfg = {"agent.model.planning": "claude-opus-5-5",
       "agent.model.remediation": "claude-haiku-5-5"}
check("planning routes to its override",
      modelroute.route(cfg, modelroute.PLANNING, DEFAULT) == "claude-opus-5-5")
check("remediation routes to its override",
      modelroute.route(cfg, modelroute.REMEDIATION, DEFAULT) == "claude-haiku-5-5")

print("\n== an unknown or unconfigured task falls back to the default ==")
check("a task kind with no key -> default",
      modelroute.route(cfg, modelroute.POC, DEFAULT) == DEFAULT)
check("an entirely unknown task name -> default",
      modelroute.route(cfg, "no-such-task", DEFAULT) == DEFAULT)
check("empty cfg -> default",
      modelroute.route({}, modelroute.PLANNING, DEFAULT) == DEFAULT)
check("None cfg -> default",
      modelroute.route(None, modelroute.PLANNING, DEFAULT) == DEFAULT)

print("\n== a blank or whitespace override falls back, never routes to '' ==")
check("blank override -> default",
      modelroute.route({"agent.model.poc": ""}, modelroute.POC, DEFAULT) == DEFAULT)
check("whitespace override -> default",
      modelroute.route({"agent.model.poc": "   "}, modelroute.POC, DEFAULT) == DEFAULT)
check("override is trimmed",
      modelroute.route({"agent.model.poc": "  gpt-4o  "}, modelroute.POC,
                       DEFAULT) == "gpt-4o")
check("task name is case-insensitive",
      modelroute.route({"agent.model.planning": "m"}, "PLANNING", DEFAULT) == "m")

print("\n== the setting key is the documented shape ==")
check("setting_key", modelroute.setting_key("planning") == "agent.model.planning")
check("every task has a settings_spec entry", True)  # checked below

print("\n== settings_spec carries one override key per task ==")
from app import settings_spec  # noqa: E402

keys = {e["key"] for e in settings_spec.SPEC}
for task in modelroute.TASKS:
    check(f"settings_spec has {modelroute.setting_key(task)}",
          modelroute.setting_key(task) in keys)
check("each override defaults to empty (use the provider model)",
      all(e.get("default") == "" for e in settings_spec.SPEC
          if e["key"].startswith("agent.model.")))

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
