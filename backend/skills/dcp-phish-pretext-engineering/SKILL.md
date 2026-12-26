---
name: Phishing pretext design
description: Plans the story, sender, timing and smallest useful target list from OSINT. Use before building an authorized phishing campaign.
category: Social engineering
keywords: [social engineering]
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Phishing pretext design

The pretext is the campaign. A technically perfect evilginx2 proxy
behind an implausible story converts nobody and burns the engagement.
Design the story first, from real OSINT, then pick the smallest target
set that proves the objective.

## Inputs

- the rules of engagement: permitted pretext classes, out-of-scope users,
  VIP exclusions, `data_handling`.
- OSINT handoff (from the OsintOperator): employee list, org chart,
  email format, tech stack, current events (mergers, migrations).

## Build the pretext

1. **Pick a scenario the target already expects.** The best pretexts
   ride a real process: an in-progress SSO/MFA migration, a benefits
   open-enrollment window, a shared-document notification from a tool
   the org actually uses (read the tech stack from OSINT).
2. **Choose the sender persona.** Internal IT, a known SaaS vendor, or
   a real internal sender — but ONLY impersonate an internal employee
   if `the permitted actions in the rules of engagement` allows it.
3. **Define the call to action.** One click → the lure domain. Keep it
   single-step.

## Target shortlist

- Start with 1–3 users for the first wave (validate deliverability +
  detection window before scaling).
- EXCLUDE anyone in `out_of_scope` or flagged `vip: true`.
- Prefer roles that satisfy the objective (e.g. for cloud access,
  target an engineer with console access, not reception).

## Forbidden lure patterns

- NEVER promise monetary reward or threaten immediate termination —
  these spike helpdesk volume and break blue-team coverage.
- NEVER use a brand that could be confused with a different customer.

## Output
