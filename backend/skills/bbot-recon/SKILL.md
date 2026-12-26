---
name: Recursive domain discovery
description: Expands seed domains into subdomains, certificates, addresses and live web services. Use early in an engagement or when new root domains are added.
category: Reconnaissance
triggers:
  - port:53
  - service:domain
roe_tier: recon
ghost_tasks:
  - amass
  - dnsx
  - httpx
version: "1.0.0"
---

# Recursive domain discovery

## When to use
Early in an engagement, or when new root domains are added.

## Steps
1. Start from the domains in scope; do not add a domain because it merely looks related.
2. Enumerate names passively first, then resolve them.
3. Feed certificate names and reverse lookups back in until nothing new appears.
4. Probe live hosts for web services and record technology.
5. Put anything doubtful in domain candidates for a person to approve.
6. If an operator runs an external recon tool, import its output instead of copying it into the chat.

## Evidence and reporting
Record the source of every new asset. Report dangling records and exposed management services separately.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
