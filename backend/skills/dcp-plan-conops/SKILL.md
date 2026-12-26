---
name: "Concept of Operations (CONOPS) Generator"
description: "Concept of Operations document creation — executive summary, threat actor profiling, attack narrative, kill chain design, communication plan, deconfliction."
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Concept of Operations (CONOPS) Generator

The CONOPS bridges the legal RoE and the tactical engagement plan. It must be **readable by a CEO** while containing **enough detail for operators**.

## When to Use

- After `plan/roe.json` exists
- User says "create CONOPS", "design the operation", "build threat model"
- When the operator wants to design or revise a CONOPS. A direct Red run may build engagement plan from the system RoE without this optional document.

## Prerequisites

Read `plan/roe.json` first — scope and boundaries constrain the CONOPS.

Use the inline schema tables below for `CONOPS`, `ThreatActor`, and `KillChainPhase` fields. The deconfliction-template skill describes `DeconflictionPlan`. Skillogy returns skill bodies without sibling reference files.

## Workflow

### Threat model and narrative

Use the tier table and RoE Constraint→Profile Implication table in get_skill("dcp-plan-threat-profile") to propose a threat profile. Ask the operator about material choices such as motivation, initial access, operation sequence, and success criteria when these are not already confirmed.

Use the confirmed **motivation**, **initial access vector**, and measurable
**success criteria**. Do not invent the engagement's end-state. Draft the attack
narrative from RoE scope, threat profile, and success criteria; derive objectives
from that same context. Coordination belongs in `ContactPlan`;
`CONOPS.communication_plan` is deprecated. Proposed deconfliction markers belong
in `DeconflictionPlan` and must not be described as configured without evidence.

### Kill-chain design

Based on RoE scope + threat profile, select applicable phases using the active planning schema; do not depend on a sibling reference file that Skillogy cannot return.

**Key rule**: Don't include phases outside RoE scope. Recon-only engagement → only `recon` phase.

### Output

1. Create or revise `plan/conops.json` with the matching `CONOPS` schema.
2. Keep the embedded `threat_actors` summary consistent with the standalone threat profile when present. Related document revisions and bundle publication follow the selected planning workflow.

### Validation

- Executive summary contains no jargon or tool names
- Kill chain phases align with RoE scope
- All MITRE ATT&CK technique IDs are valid
- Timeline has concrete date ranges
- At least 2 success criteria defined

## Generation Rules

1. **Executive summary = non-technical** — no tool names, no jargon
2. **Threat actor TTPs must reference MITRE ATT&CK IDs**
3. **Kill chain scoped to RoE** — no exploitation phase in recon-only engagement
4. **Timeline uses absolute dates** — never relative
5. **Deconfliction markers are proposals until confirmed**; `communication_plan` is DEPRECATED — write coordination details to `ContactPlan` instead
