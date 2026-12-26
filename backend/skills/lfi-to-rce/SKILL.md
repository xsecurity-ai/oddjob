---
name: File inclusion to code execution
description: Assesses whether a confirmed local file read can lead to code execution, using harmless markers. Use after LFI is proven.
category: Web
triggers:
  - fingerprint:php
roe_tier: active
version: "1.0.0"
---

# File inclusion to code execution

## When to use
A parameter demonstrably reads or includes a local file.

## Steps
1. Confirm the read with a harmless known file.
2. Identify the runtime version and which stream wrappers are enabled.
3. Consider log, session, upload and wrapper-chain routes, and which of them leave residue.
4. Prove execution only with a harmless marker, and only if the rules of engagement allow it.
5. Never write a persistent shell; record anything you changed and tell the client.

## Evidence and reporting
Show the include, the route used and the marker output. If execution was not attempted, report the file read and say so.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
