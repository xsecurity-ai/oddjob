---
name: Patch comparison for a target
description: Compares vulnerable and fixed releases to write a harmless check for the flaw. Use when a target's version has a fix but no public detail.
category: Source code review
triggers:
  - fingerprint:version
roe_tier: recon
version: "1.0.0"
---

# Patch comparison for a target

## When to use
A target runs a version with a published fix and no public detail.

## Steps
1. Pin the target version from evidence.
2. Get both releases from the vendor or repository.
3. Diff them and read the changes to input handling and authorization.
4. Write the narrowest harmless check that tells the two apart.
5. Run it on a local copy before the target.

## Evidence and reporting
State whether the version is inferred or the behaviour was observed. Do not report on version alone as confirmed.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
