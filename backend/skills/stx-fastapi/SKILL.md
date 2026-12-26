---
name: FastAPI application testing
description: Tests missing route dependencies, scope checks, Pydantic binding, proxy trust and WebSocket access in FastAPI. Use when /docs or Uvicorn headers appear.
category: Platforms and frameworks
keywords: [Starlette, ASGI, Python, OpenAPI, Depends, UploadFile, Jinja2]
triggers:
  - fingerprint:fastapi
  - fingerprint:uvicorn
roe_tier: active
ghost_tasks:
  - httpx
version: "1.0.0"
---

# FastAPI application testing

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
A host serves `/docs`, `/redoc` or `/openapi.json` in FastAPI's format, sends `server: uvicorn`, or returns errors shaped like `{"detail": [...]}`.

## Identify
- Fetch `/openapi.json`, also under prefixes such as `/api` and `/v1`. Record paths, parameters and security schemes.
- Routes declared with `include_in_schema=False` are absent. Look for them in the front end's scripts.
- Resolve the Starlette version separately from FastAPI and check both for advisories.
- With source, list which dependencies apply to the application, each router and each route.

## What to test
### Missing or weak dependencies
- Request each route signed out, as a user and as an administrator. One route without the dependency its neighbors have is the most common flaw.
- `OAuth2PasswordBearer` only extracts a token string. Send a well-formed token with a bad signature to check that something verifies it.
- `Depends` in place of `Security` does not enforce scopes. Use a valid token that lacks the scope.
- Apps mounted under `/admin`, `/static` or `/metrics` can sit outside the main app's checks.

### Object access
Swap identifiers between two test accounts. Check tenant headers, and background jobs that act on an identifier later without checking the owner again.

### Input models
- `extra = "allow"` keeps fields the model does not declare. Add `role` or `owner_id` to your own record and read it back.
- Union types and type coercion can choose an unexpected branch.
- Send the same data as JSON, form and multipart; each can reach different validation.

### Browser and proxy trust
- There is no built-in CSRF protection. Test cookie-based sessions for it.
- Check a broad `allow_origin_regex` with credentials.
- `X-Forwarded-For` is trusted when proxy headers are enabled for any sender. Test whether it changes an address check.
- Without a trusted host check, the Host header can reach links in emails. Test with your own account.

### Server-side flaws
- Templates built from input: send `{{7*7}}` and look for `49`.
- Features that fetch a URL: use an address you control first.
- Uploads: check whether the supplied file name affects the storage path, using a harmless file.

### WebSockets
Check that a connection needs authentication, checks the origin, and authorizes each message, not only the handshake.

## Verify
Show paired requests that differ in one way. With source, name the router or route that lacks the dependency.

## False positives
- Public documentation for an API that is meant to be public.
- A 422 reply, which is only input validation.
- Extra fields accepted and then ignored.
