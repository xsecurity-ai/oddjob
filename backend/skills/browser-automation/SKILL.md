---
name: Browser-driven workflow testing
description: Drives a real browser to sign in, walk each role's workflows and capture traffic. Use when a crawler cannot follow scripts or multi-step flows.
category: Web
triggers:
  - fingerprint:react
  - fingerprint:angular
  - fingerprint:vue
roe_tier: active
version: "1.0.0"
---

# Browser-driven workflow testing

## When to use
The application needs scripts to render or has multi-step flows a crawler cannot follow.

## Steps
1. Record the sign-in once with a supplied test account and reuse the session.
2. Walk each role through its main workflows while capturing traffic.
3. Watch for client-side checks that the server does not repeat.
4. Avoid buttons that delete, pay or send messages.
5. Sign out and remove test data at the end.

## Evidence and reporting
Keep screenshots and the matching requests, with tokens masked.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
