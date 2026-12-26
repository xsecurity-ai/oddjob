---
name: Nuclei template scanning
description: Chooses safe templates for a known service and turns matches into verified leads. Use when active scanning of a web service is allowed.
category: Reconnaissance
roe_tier: active
ghost_tasks:
  - nuclei
version: "1.0.0"
---

# Nuclei template scanning

## When to use
A web service is known and the rules of engagement allow active scanning.

## Steps
1. Fingerprint first and choose templates for what is there.
2. Exclude denial-of-service, intrusive and credential-guessing templates.
3. Respect the agreed request rate.
4. Reproduce every match by hand or with a confirm task.
5. A silent run against an unreachable host proves nothing; check reachability.

## Evidence and reporting
File only reproduced matches, with the template id, request and response.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
