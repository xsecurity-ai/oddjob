---
name: Authentication bypass (source code)
description: Reviews route guards, role checks, tenant boundaries and multi-step sign-in for missing checks. Use when you have the application's source.
category: Source code review
keywords: [authorization, route guard]
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Authentication bypass (source code)

## Targets
- Endpoints with role-based access
- Admin-only routes
- Tenant-scoped resources
- Multi-step auth flows (MFA, password reset)

## Common failure patterns
- Missing middleware on one route variant
- Trusting client-controlled role/tenant fields
- TOCTOU between check and action
- Alternate API versions lacking guard checks

## Validation
- Positive: low-priv session performs high-priv action.
- Negative: same request with expected guard path should deny.
