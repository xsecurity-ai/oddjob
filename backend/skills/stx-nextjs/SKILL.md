---
name: Next.js application testing
description: "Tests middleware bypass, server actions, caching, page data leaks and the image optimizer in Next.js apps. Use when pages load files from /_next/."
category: Platforms and frameworks
keywords: [React Server Components, RSC, App Router, NextAuth, CVE-2025-29927, CVE-2025-55182, React2Shell, ISR, Vercel]
triggers:
  - fingerprint:next.js
  - fingerprint:/_next/
roe_tier: active
ghost_tasks:
  - httpx
  - katana
version: "1.0.0"
---

# Next.js application testing

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
Pages load files from `/_next/`, send `X-Powered-By: Next.js`, or contain a `__NEXT_DATA__` script.

## Identify
- Read `/_next/static/<build>/_buildManifest.js` for the route list, and look for `.map` files beside the chunks.
- Read `__NEXT_DATA__` and streamed page data for fields the page does not show.
- Note which router serves each route (App or Pages), and where it runs (Node or Edge).
- Record server action identifiers from requests that carry a `Next-Action` header.
- Pin the version from source, a lockfile or a source map. If you cannot, say that it is unknown.

## What to test
### Middleware
- Authorization that exists only in middleware is weak. CVE-2025-29927 let an external `x-middleware-subrequest` header skip it on affected versions; some hosts strip the header. Compare one protected page with and without it.
- Try path forms that middleware and the router may read differently: doubled slashes, a trailing slash and encoded characters.
- A redirect is not a bypass. You need the protected content.

### Server actions and route handlers
- Call an action directly, outside its page, as a lower-privileged test user. Actions are public endpoints.
- Swap object identifiers in the arguments between two test accounts.
- Compare the same operation in the Pages API, a route handler and an action.

### React Server Components
CVE-2025-55182 allows code execution through the request decoder of affected React packages, even when the app defines no actions. Confirm by version and the vendor's advisory. Do not send an execution payload without the operator's approval.

### Caching
- Request a personal page as A, then as B and signed out, with a unique query string so real visitors never receive your copy.
- With source, check what `use cache`, `fetch` caching and page revalidation store, and whether the user or tenant is part of the key.
- Check that on-demand revalidation and preview mode need a strong secret.

### Page data
Compare server-supplied props with what the page shows: whole user records, internal notes and tokens are common leaks.

### Image optimizer
Read `remotePatterns` when you have source. Test `/_next/image?url=` with an address you control, then with an agreed internal canary.

### Sign-in with NextAuth
Check `callbackUrl` for open redirects, and that both routers apply the same session check.

## Verify
Show two requests that differ in one way, and the protected content in one response. For cache flaws, show A's test data in B's response.

## False positives
- A route listed in the manifest that is not deployed.
- `NEXT_PUBLIC_` values, which are public by design.
- A different status code with no protected content.
