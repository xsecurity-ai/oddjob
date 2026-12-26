---
name: "Static scanning of exposed source"
description: "When source, manifests or build artifacts are exposed, scan them for flaws, vulnerable dependencies and secrets."
triggers:
  - fingerprint:git
  - fingerprint:sourcemap
  - fingerprint:package.json
roe_tier: recon
ghost_tasks:
  - semgrep
  - trufflehog
  - osv
version: "1.0.0"
---

# Static scanning of exposed source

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
