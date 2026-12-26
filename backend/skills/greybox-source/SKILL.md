---
name: "Source-guided coverage"
description: "Inventory routes, authentication hints and risky sinks in a repository to decide what to test live."
triggers:
  - fingerprint:git
  - fingerprint:source
roe_tier: recon
ghost_tasks:
  - semgrep
version: "1.0.0"
---

# Source-guided coverage

## When to use
You have both the source and a running copy in scope.

## Steps
1. List every HTTP route with its method and handler.
2. Note which routes declare authentication and which do not.
3. Flag sinks for query, command, path, request-forgery, deserialisation, template, redirect and script injection.
4. Record each route and sink pair as an intent so coverage shows what is untested.
5. Test unauthenticated routes with sinks first. Do not execute the repository.

## Evidence and reporting
Mark every pair confirmed, ruled out or not tested, with the reason.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
