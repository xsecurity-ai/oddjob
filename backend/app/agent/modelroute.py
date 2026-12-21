"""Model routing: which model runs which agent task (Phase 0.2).

The agent and its workers all resolve ONE model today (`routers/agent._resolve`:
project override, else the site `agent.<provider>_model`, else a built-in
default). But the tasks are not alike — drafting a remediation paragraph or a
PoC template is cheap work a small model does well, while planning a campaign or
judging a proof wants the strongest model available. Paying the strong model's
price for every triage draft is waste; using the cheap model to plan is a false
economy.

This is the thin lookup that lets an operator split them. A per-task override
lives in Site Config at `agent.model.<task>`; `route()` returns it when set and
falls back to the resolved default otherwise — so routing can only ever redirect
a task an operator has *deliberately* pointed elsewhere, and a deployment that
configures nothing behaves exactly as before. No benchmarking, no provider
switch (the token and provider are already resolved); just a model-name lookup
the workers pass their default through.
"""
from __future__ import annotations

#: The task kinds a worker names when it asks which model to use. Cheap work
#: (drafting) on the left, strong work (deciding) on the right — but which model
#: is which is the operator's call, set per task in Site Config; this module
#: only maps a task to the configured name or the default.
TRIAGE = "triage"            #: triage / classification drafting
REMEDIATION = "remediation"  #: remediation-text drafting
POC = "poc"                  #: PoC-template drafting
PLANNING = "planning"        #: campaign planning (strong)
VALIDATION = "validation"    #: proof / evidence judgement (strong)
TASKS = (TRIAGE, REMEDIATION, POC, PLANNING, VALIDATION)

#: Where a per-task override is read from. One Site Config key per task, so
#: adding a route is a `settings_spec` entry and no new plumbing.
SETTING = "agent.model.{task}"


def setting_key(task: str) -> str:
    """The Site Config key a `task`'s model override is read from."""
    return SETTING.format(task=(task or "").strip().lower())


def route(cfg: dict | None, task: str, default: str) -> str:
    """The model configured for `task`, else `default`.

    `cfg` is the settings dict the caller already resolved (`load_all`);
    `default` is the model `_resolve` picked. An unknown task, an unset
    override, or a blank one all fall back to `default`, so this never leaves a
    worker without a model and never overrides a task nobody configured.
    """
    override = str((cfg or {}).get(setting_key(task)) or "").strip()
    return override or (default or "").strip()
