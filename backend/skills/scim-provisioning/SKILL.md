---
name: User provisioning API testing
description: Tests the SCIM endpoints that create, change and remove accounts for a company. Use when an application offers single sign-on or directory sync.
category: API
keywords: [SCIM, Okta, Entra, directory sync, deprovisioning, tenant isolation, identity]
triggers:
  - fingerprint:/scim
roe_tier: active
version: "1.0.0"
---

# User provisioning API testing

## When to use
A business application lets companies connect their identity provider. Most then offer SCIM, a standard API that creates and removes users. It holds the most powerful token a customer has, and gets less testing than the sign-in page.

You need a test company (tenant) in the application, ideally two, with permission to connect provisioning. A person sets this up. Without one, only the first section applies.

## Find it
Common bases are `/scim/v2`, `/scim`, `/api/scim/v2` and `/scim/v2/<tenant>`. Ask each for:

```
GET /scim/v2/ServiceProviderConfig HTTP/1.1
Host: app.acme.example
Accept: application/scim+json
```

`/Schemas` and `/ResourceTypes` may also answer without a token. The standard allows that, so it is not a finding. `GET /Users?count=1` without a token must be refused. If it answers with a user, that is critical: stop there and record it.

Also read the product's help pages and `search_web_assets` for `scim`.

## With a test tenant
Do everything on users you created, named so that they are easy to find, such as `oddjob-test-1@acme.example`.

**1. Between tenants.** Use tenant A's token with tenant B's user identifier, on GET first. Then try B's tenant name in the path with A's token. Then filters: `GET /Users?filter=userName eq "test-b@acme.example"` must find nothing.

**2. Taking over an existing person.** Where most serious flaws are:
- As A, create a user whose email address belongs to your **own** test user in B. Are the two joined? Can A now sign in as that user, or change their password or email address?
- Change a user's `userName` or `emails` to an address on a domain A never verified.
- Repeat with different letter case and with a `+tag`.

**3. Raising rights.** On your test user, send `roles`, `entitlements`, `userType` or `groups` with an administrator's value. Try adding the user to a group through `PATCH /Groups/<id>`. Read the user again: only a stored change counts.

**4. Removing access.** Set `active` to false and, for another user, DELETE. Then check with that user's open session, refresh token, API key and mobile sign-in. Each should stop. Note how long each one lasts.

**5. The token.** Who in the tenant can see it? Can it be read again after creation? Does it expire? Does the old one stop after rotation? Does an ordinary API token work here, or this token elsewhere?

**6. Filters.** `filter`, `sortBy` and `attributes` are parsed by the server. Try one harmless syntax error and read the answer. A database error is a lead for `stx-query-language-injection`. Ask for `attributes=password` once: it must never be returned.

## What counts as proof
The pair of requests under two tenants with your own marker in the answer, or a sign-in to your own second test user that should not have been possible. For removal: the time access was removed and a later request that still worked.

## False positives
- Public schema and configuration documents.
- Joining accounts on a domain that the tenant did verify. That is intended.
- A session that ends within its documented lifetime. Report the delay, not a bypass.
- An echo of the field you sent that was not stored.

## When to stop
Never list a real tenant's users, and never change or remove a user you did not create. One proven crossing between tenants is enough: tell a person at once.

## What to record
The base address, sign-in method, each test with its result, and the list of test users to remove. Remove them at the end and record that too.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
