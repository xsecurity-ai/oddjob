---
name: "External scan platforms"
description: "Bring results from another scanning platform into the engagement without duplicating or trusting them blindly."
triggers:
  - fingerprint:scanner
roe_tier: recon
version: "1.0.0"
---

# External scan platforms

## When to use
The team or client already runs a separate scanner or asset platform.

## Steps
1. Confirm its targets match this project scope.
2. Export results in a supported import format and import them strictly.
3. Review hosts the import held back before adding them.
4. Merge duplicates with what ghosts already found.
5. Re-verify anything above low severity.

## Evidence and reporting
Keep the source platform and scan date on each imported item.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
