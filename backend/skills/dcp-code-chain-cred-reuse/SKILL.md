---
name: "Chain: Credential Reuse Pivot"
description: "Build chains where leaked or weak credentials pivot across services to privileged access."
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Chain: Credential Reuse Pivot

## Canonical path
1. Obtain credential (leak, default, weak hash crack).
2. Reuse across adjacent services.
3. Escalate privileges and reach crown jewel.

## Graph guidance
- Represent creds as `credential` nodes.
- Use `auth_as` and `grants` edges to model blast radius.
