---
name: Ghidra code analysis
description: Guides an operator through finding and reading the functions that handle untrusted input. Use when a binary review needs decompiled code.
category: Reverse engineering
triggers:
  - fingerprint:elf
  - fingerprint:pe
  - fingerprint:macho
  - fingerprint:firmware
roe_tier: recon
version: "1.0.0"
---

# Ghidra code analysis

## When to use
A binary review needs decompiled code. Oddjob does not run Ghidra; an operator does and records results.

## Steps
1. Import the binary with its hash noted and let auto analysis finish.
2. List imports of network, file, parsing and process functions; follow cross references back to entry points.
3. Rename and type as you learn so later reading is cheaper.
4. Check length arithmetic, copy sizes, format strings and command construction on those paths.
5. Save the project with the engagement files, not on a shared service.

## Evidence and reporting
Record the function, address, decompiled excerpt and why input reaches it.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
