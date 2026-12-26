---
name: "Finding evidence"
description: "Record findings only with real captured traffic or output that another person can check."
triggers:
  - fingerprint:web-app
roe_tier: recon
version: "1.0.0"
---

# Finding evidence

## When to use
Before filing or confirming any finding.

## Steps
1. Log attempts and observations in the logbook; file a finding only for a confirmed issue.
2. Quote requests and responses exactly as captured; never reconstruct or tidy them.
3. Attach the proof of concept and say which exit result it gave.
4. Keep third-party intelligence separate from what you observed.
5. If the evidence changes or cannot be reproduced, say so and lower the status.

## Evidence and reporting
Each finding needs target, request, response, impact and how to repeat it. Mask secrets and personal data.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
