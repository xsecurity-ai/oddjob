---
name: Credential reuse attack chain
description: Links a leaked or weak credential to access on neighboring services and then to higher privileges. Use when a credential finding may lead further.
category: Exploitation
keywords: [credential pivot]
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Credential reuse attack chain

## Canonical path

PERSON ONLY: this step is done by a person, and only where the engagement's rules explicitly allow it. The agent never runs it.
1. Obtain credential (leak, default, weak hash crack).
2. Reuse across adjacent services.
3. Escalate privileges and reach crown jewel.
