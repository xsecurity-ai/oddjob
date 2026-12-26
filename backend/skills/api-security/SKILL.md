---
name: API authorization testing
description: Tests object and function authorization, mass assignment and token handling across roles. Use when endpoints are known and you have test accounts.
category: API
triggers:
  - fingerprint:swagger
  - fingerprint:openapi
  - fingerprint:graphql
roe_tier: active
ghost_tasks:
  - httpx
  - graphql
version: "1.0.0"
---

# API authorization testing

## When to use
Endpoints are known and you have at least one account, ideally two at different privilege levels.

## Steps
1. Build a matrix of endpoint against anonymous, user A, user B and administrator.
2. Swap object identifiers between users A and B on every read and write of test data you own.
3. Call privileged functions with the lower account.
4. Add fields the client never sends, such as role or owner, to create and update requests on your own records.
5. Check token expiry, signature checking and logout. For a captured JSON Web Token, the Ghost task `jwt` reads it and `jwt_active` tests its signature check, both by `web_id`.
6. Stop at proof; never enumerate other people's records.

## Evidence and reporting
Show the pair of requests that differ only in identity, and the response proving access. Mask any personal data.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
