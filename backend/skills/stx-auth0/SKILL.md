---
name: Auth0 tenant and token testing
description: Tests callback URLs, API audience and scope checks, organizations, MFA policy and claim rules in apps that use Auth0. Use when sign-in redirects to Auth0.
category: Platforms and frameworks
keywords: [Universal Login, Management API, Actions, Rules, M2M, "org_id", audience confusion, "app_metadata", identity provider]
triggers:
  - fingerprint:auth0
roe_tier: operator-go
version: "1.0.0"
---

# Auth0 tenant and token testing

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
Sign-in goes to `<tenant>.<region>.auth0.com` or to a custom domain that serves Auth0 pages. The tenant is a shared service: test the customer's own configuration and APIs, not Auth0's platform.

## Identify
- Record the domain, `client_id`, `audience` and `scope` from a normal sign-in redirect.
- Read `/.well-known/openid-configuration` and `/.well-known/jwks.json`.
- Decode a test user's access token and note `aud`, `scope`, `permissions`, `org_id` and custom role claims.
- Search bundles and mobile packages for a client secret or a Management API token. File either with `add_secret_finding`.

## What to test
### Application settings
- Change `redirect_uri` one part at a time: path, subdomain, scheme and port. Any accepted value outside the application is a lead.
- Check logout URLs and web origins the same way.
- A native app's custom scheme can be claimed by another app. Check that PKCE is required.

### API token checks
Most serious flaws are in the API, not in Auth0. Send the same request with:
- a token issued for another audience
- an ID token in place of an access token
- a valid token without the needed scope or permission
- an expired token

RBAC switched on in Auth0 does nothing unless the API reads the `permissions` claim.

### Organizations
As a member of organization A, request organization B's test data. Check that the API compares `org_id`, and that access ends when membership is removed.

### Claims, rules and actions
- Test whether a user can set profile metadata at sign-up or through the profile API that later becomes a role claim. `user_metadata` is the user's to edit; `app_metadata` must not be.
- Linking accounts by email needs a verified address on both sides. Test only with accounts you own.
- With tenant access, list which Actions run and compare them with older Rules. A migrated Action that only edits the event object enforces nothing.

### Second factor
- Check that sensitive actions need the second factor, not only the sign-in page.
- Check whether the password grant is enabled for a client: it can skip the hosted page and its MFA. Use your own test account only.

## Verify
Keep the full chain: authorize request, callback, token claims and API response. Name the setting or the missing API check that caused the flaw.

## False positives
- Every altered callback is refused at the same step.
- The API rejects a wrong audience with 401 and a missing scope with 403.
- `localhost` callbacks on a client used only for development.
