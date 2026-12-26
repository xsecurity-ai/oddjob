---
name: Exposed source code scanning
description: Scans exposed repositories, source maps or build files for flaws, old dependencies and secrets. Use when a target leaks its source.
category: Source code review
keywords: [SAST, static analysis]
triggers:
  - fingerprint:git
  - fingerprint:sourcemap
  - fingerprint:package.json
roe_tier: recon
version: "1.0.0"
---

# Exposed source code scanning

## When to use
A repository folder, source map, archive or lock file is reachable.

## Steps
1. File the exposure itself first.
2. Retrieve only what is needed and keep it with the engagement.
3. Run code, secret and dependency scans as ghost tasks.
4. Triage by reachability; drop test and vendored noise.
5. Never execute the retrieved code.

## Evidence and reporting
One finding per real issue, with file, line and scanner rule. Mask secrets and check validity with a single read-only call.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
