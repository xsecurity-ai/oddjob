---
name: "Chain: IDOR to Privilege Escalation"
description: "Build chains where IDOR enables privilege escalation and high-impact control-plane actions."
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Chain: IDOR to Privilege Escalation

## Canonical path
1. IDOR modifies another user's sensitive object.
2. Escalate role/permissions or steal recovery token.
3. Perform admin-level action and show impact.

## Validation
Demonstrate before/after authorization state and downstream privileged action evidence.
