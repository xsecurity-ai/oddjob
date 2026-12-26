---
name: Browser messaging and worker flaws
description: Tests postMessage handlers, service workers, client-side path traversal and browser caches. Use when a flaw depends on windows, frames or front-end code.
category: Web
keywords: [CSPT, message listener, window.open, COOP, CSP, Cache API, web worker, Trusted Types, local network access]
roe_tier: active
version: "1.0.0"
---

# Browser messaging and worker flaws

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
The front end exchanges messages with other windows, builds request paths from the address bar, or registers a service worker. For cross-site timing and frame counting use `dcp-web-xs-leaks`; for framing use `dcp-web-clickjacking`; for script injection use `dcp-web-xss`.

## Set up
- Use a separate browser profile with test accounts only.
- Keep tokens, cookies and message contents out of logs and screenshots.
- Do not send oversized URLs, cookie floods or redirect loops to a live site.
- Remove any worker or cache entry you add.

## What to test
### postMessage
- In the scripts, find each `message` listener. Note its origin check, its expected shape and what it does with the data.
- Weak checks: none at all, `indexOf`, `startsWith`, `endsWith` without a dot, and loose patterns.
- From a page you control, open or frame the target and send a valid message. The browser sets the origin, so host your page on a name that passes the weak check.
- Check the other direction: `postMessage(data, '*')` can hand a token to any opener.
- A predictable window name can let another page take the place of the expected window.

### Client-side path traversal
- Trace a route parameter, query value or fragment into `fetch` or a similar call.
- Send encoded forms such as `..%2F` and read the final address in the network panel. Each router decodes differently.
- It becomes a finding when the changed request performs an action or its reply reaches the page. Changing only the address is not enough.

### Service workers and caches
- Record the worker's scope, its fetch handler and what it stores.
- Test whether script or input can write a cached page that a later visit loads. Use your own profile.
- Check that sign-out clears private responses.

### Content security policy
Read the policy on the exact page, and on error and API pages. Look for a missing `base-uri`, wide script hosts and reused nonces. A weak policy is a supporting fact, not a finding on its own.

### Local network access
Browsers now restrict calls from public pages to local addresses, and the rules change between versions. Record the browser version and permission state.

## Verify
- Show the origin the browser reported, or the final request address, and the resulting action.
- State the interaction needed, such as a click or an open session.
- Name the browsers you tested.

## False positives
- A listener that receives the message and then rejects it.
- A decoded path that never reaches a request.
- Behavior that needs a browser flag that users do not have.
