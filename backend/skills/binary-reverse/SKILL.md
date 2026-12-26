---
name: Reverse engineering a program
description: Works out what a program or package does when its source is not available. Use when a finding depends on behavior only the shipped file can show.
category: Reverse engineering
triggers:
  - fingerprint:elf
  - fingerprint:pe
  - fingerprint:macho
  - fingerprint:apk
  - fingerprint:asar
roe_tier: recon
version: "1.0.0"
---

# Reverse engineering a program

## When to use
A behaviour matters to a finding and only the shipped artifact can answer it.

## Steps
1. State the question first, for example how a licence check or token is built.
2. Unpack containers and installers before reading code.
3. Work outward from strings, imports and symbols tied to the question.
4. Confirm a reading by running the code path in an isolated machine where possible.
5. Never run an unknown binary on a host holding engagement data.

## Evidence and reporting
Cite function addresses or file paths for each claim, and mark what is inferred rather than observed.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
