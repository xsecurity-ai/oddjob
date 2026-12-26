---
name: Source code audit
description: Follows untrusted input to sensitive operations and reviews authentication and query code. Use when source for the deployed version is available.
category: Source code review
triggers:
  - fingerprint:git
  - fingerprint:source
roe_tier: recon
version: "1.0.0"
---

# Source code audit

## When to use
Source is supplied by the client, public for the exact version, or exposed by the target.

## Steps
1. Pin the version that is actually deployed.
2. Map entry points that need no authentication first.
3. Run static, secret and dependency scans, then read around each hit.
4. Read authentication, authorization, file handling, deserialisation and query building by hand.
5. Prove reachable issues against the target only when the rules of engagement allow it.

## Evidence and reporting
Cite file and line, the path from input to sink, and whether it was confirmed live.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
