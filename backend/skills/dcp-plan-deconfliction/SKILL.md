---
name: "Deconfliction Plan Generator"
description: "Deconfliction plan generator: distinguish authorized engagement activity from real incidents."
roe_tier: recon
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Deconfliction Plan Generator

## When to Use

When designing or revising deconfliction, use the system-provided `plan/roe.json` and any current CONOPS and contact plan as context.

## Workflow

1. Preserve confirmed decisions from an existing plan. Use the same `engagement_name` as RoE.
2. Record approved source IPs, user-agent markers, tool hashes, or testing windows in `identifiers`. Each entry needs `type` and `value`; put context in `description`. Do not invent infrastructure or claim a marker is configured when it is only proposed.
3. Set `notification_procedure` for the active phases authorized by RoE. Use the confirmed SOC contact from the contact plan when one exists. An absent contact or endpoint does not authorize contacting a third party.
4. Populate `deconfliction_code` only with an operator-confirmed code; otherwise retain its empty default. Identify missing material coordination decisions.
5. Validate `plan/deconfliction.json` against `DeconflictionPlan`. Deconfliction identifiers never expand scope or override abort triggers. Bundle publication follows the selected planning workflow.
