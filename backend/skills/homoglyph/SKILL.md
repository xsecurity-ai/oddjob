---
name: "Unicode look-alike testing"
description: "Test how input checks, proxies and backends normalise look-alike and compatibility characters."
triggers:
  - fingerprint:web-app
roe_tier: active
ghost_tasks:
  - replay
version: "1.0.0"
---

# Unicode look-alike testing

## When to use
A filter, account name check or allow list may compare strings before another layer normalises them.

## Steps
1. Pick one harmless canary string per input.
2. Send variants: compatibility forms, confusable letters, combining marks and case-folding oddities.
3. Compare what was accepted, stored, displayed and matched.
4. Use only test accounts when checking for name collisions.
5. This is a test of normalisation, not a way to hide payloads from monitoring.

## Evidence and reporting
Show the input bytes, the stored or matched form, and the security decision that differed.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
