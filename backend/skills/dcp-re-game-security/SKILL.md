---
name: Game client security research
description: Reviews a game's client, protocol, replay handling and server authority on local builds. Use only for self-hosted or owned game targets.
category: Reverse engineering
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Game client security research

## Scope

Use only local, self-hosted, or intentionally vulnerable game targets with
written authorization. Do not create or deploy online-game cheats, anti-cheat
bypasses, ban evasion, aim assistance, overlays, memory manipulation, or
multiplayer disruption tooling.

## Research workflow

1. **Pin client and server builds.** Record executable hashes, engine version,
   platform, symbols, server commit, and local-lab topology before inspection.
2. **Map trust boundaries.** Identify which values are authoritative on the
   server: inventory, currency, movement, progression, matchmaking, replay, and
   entitlement state. Classify client-only checks as hypotheses until server
   state is measured.
3. **Analyze accepted artifacts.** Inspect local save files, replay formats,
   asset bundles, protocol schemas, and debug telemetry. Keep raw captures and
   parsed summaries separate.
4. **Validate safely.** Submit the minimum input to the self-hosted target and
   record the server-observed state transition. Run the corresponding ordinary
   player action as the negative control.
5. **Evaluate defenses.** Exercise anti-tamper and telemetry only as a defender:
   confirm expected alerts, integrity checks, and server-side rejection after a
   local test case. Never develop an evasion workflow.

## Promotion rule

A reportable finding must include the pinned build identity, minimal replay or
request, packet/trace evidence, server-side state delta, baseline result, and a
post-remediation replay. A client-only display change is not proof of impact.
