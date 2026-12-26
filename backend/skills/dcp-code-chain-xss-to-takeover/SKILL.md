---
name: XSS to account takeover chain
description: Links script execution to session theft or a privileged action, with evidence from browser and server. Use when an XSS is confirmed.
category: Exploitation
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# XSS to account takeover chain

## Canonical path
1. Confirm script execution in victim context.
2. Steal session/CSRF token or trigger privileged action.
3. Use stolen material to access victim/admin account.
4. Demonstrate durable account impact.

## Validation
Include both browser-side evidence and server-side action confirmation.
