---
name: Electron desktop app review
description: Checks fuses, context isolation, preload bridges, IPC and update handling. Use when an Electron client is in scope.
category: Reverse engineering
triggers:
  - fingerprint:electron
  - fingerprint:asar
roe_tier: recon
version: "1.0.0"
---

# Electron desktop app review

## When to use
A desktop client built on Electron is in scope.

## Steps
1. Record the app and Electron versions.
2. Read the fuse settings: run-as-node, node options, inspect arguments, archive integrity.
3. Unpack the application archive and check context isolation, node integration and sandbox per window.
4. Review preload bridges and IPC handlers for calls that reach files or processes.
5. Check how updates are fetched and verified.

## Evidence and reporting
Quote the setting or code. Show what an attacker must already control for each issue to matter.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
