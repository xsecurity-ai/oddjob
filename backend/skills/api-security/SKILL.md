---
name: API authorization testing
description: Tests object and function authorization, mass assignment and token handling across roles. Use when endpoints are known and you have test accounts.
category: API
keywords: [BOLA, BFLA, broken object level authorization, access matrix, excessive data exposure]
triggers:
  - fingerprint:swagger
  - fingerprint:openapi
  - fingerprint:graphql
roe_tier: active
ghost_tasks:
  - httpx
  - graphql
version: "2.0.0"
---

# API authorization testing

## When to use
Endpoints are known (see `api-recon`) and you have at least one test account, ideally two equal users and one with more rights.

## Before you start
1. `list_test_accounts` shows the accounts you were given. If there are none, test only the anonymous column and ask a person for two. Never guess a login or use a default one.
2. `list_web_addresses` and `get_web_packet` find a captured request for each route. Reuse its exact headers.
3. Create one record as user A and one as user B. Use only these in write tests.

## Build the matrix
One row per route and method, one column per identity: anonymous, user A, user B, administrator. Write the expected answer first, then test. Order the rows: changes state, returns personal data, takes an identifier, everything else.

## Test each row
Use `replay_request` with the captured request and change one thing at a time.

**Another user's object.** Send A's session with B's identifier:

```
GET /api/orders/B-ORDER-ID HTTP/1.1
Host: api.acme.example
Authorization: Bearer <user A>
```

Then send the same request as B. Access is proven when A receives B's own values, such as the label you typed into B's record.

Try the identifier everywhere it appears: path, query, body, header, a nested object and a list (`ids=[A,B]`). A check on one is often missing from another. Also try export, print, attachment and history routes for the same object.

**A privileged function.** Call each administrator route as A. Use one that reads, or changes only your own record. If the only proof would change someone else's data, stop and ask a person.

**A field the client never sends.** Read your own record, then return it with one extra field, such as `"role": "admin"`, `"owner_id"` or `"verified": true`. Read it again. Only a changed stored value counts; an echoed one does not. Put the old value back.

**Too much in the answer.** Compare what the page shows with what the JSON holds. Look for password hashes, internal notes and other people's email addresses.

**Method and version.** Try the same path under an older version, and with `X-HTTP-Method-Override` on your own record.

**Tokens.** Queue `jwt` with the captured request's `web_id` to read a token, and `jwt_active` to test its signature check. By hand: is the token refused after sign-out, after expiry, and on another service that shares the issuer?

**GraphQL.** Test by field and by nested object. A check on `order(id)` may be missing on `user { orders }`.

## What counts as proof
A pair of requests that differ only in identity, and a response containing data that belongs to the other identity. Add a control: the same request with no session must be refused.

## False positives
- Status 200 with an error body, an empty list or your own data.
- A record that is public by design. Sign out and ask again.
- Two test accounts in the same organization that are meant to share.
- A cached answer. Repeat with a unique query string.
- An identifier that cannot be guessed is still broken authorization, but say how an attacker would obtain it. Severity depends on it.

## When to stop
One pair of requests proves the flaw. Do not walk through identifiers or count other people's records. If real personal data comes back, stop, mask it and tell a person.

## What to record
- `add_finding` with both requests, both responses and the control, per root cause and not per route. List the other affected routes in the description.
- `add_logbook_entry` for rows that passed, so nobody repeats them.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
