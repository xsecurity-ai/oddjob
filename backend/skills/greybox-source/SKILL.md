---
name: Source-guided test planning
description: Lists routes, authentication and risky sinks in source to decide what to test live. Use when you have both the code and a running copy.
category: Source code review
keywords: [grey box]
triggers:
  - fingerprint:git
  - fingerprint:source
roe_tier: recon
version: "1.0.0"
---

# Source-guided test planning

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
