---
name: "Binary security review"
description: "Triage a compiled program for hardening gaps, secrets and dangerous input handling."
triggers:
  - fingerprint:elf
  - fingerprint:pe
  - fingerprint:macho
roe_tier: recon
ghost_tasks:
  - trufflehog
version: "1.0.0"
---

# Binary security review

## When to use
The client supplied a binary, or one was downloadable from an in-scope host.

## Steps
1. Record file type, architecture, hash and signature.
2. Check hardening: position independence, stack protection, non-executable memory, relocation protection.
3. Extract strings for keys, endpoints and version banners.
4. Identify bundled libraries and their versions, and check them for known flaws.
5. List where external input enters and which unsafe functions it can reach.

## Evidence and reporting
Give the hash, offset and tool output. A dangerous function with no path from input is a note, not a vulnerability.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
