---
name: Insecure defaults in source code
description: Finds settings that leave an application open when nobody sets them, such as fallback secrets. Use when reviewing source or deployment files.
category: Source code review
keywords: [fail open, fallback secret, hardcoded key, debug mode, misconfiguration, sharp edges]
roe_tier: recon
version: "1.0.0"
---

# Insecure defaults in source code

## When to use
You have source or deployment files for something that is running. The question: **if a setting is missing or wrong, does the application stop, or run unsafely?** Stopping is correct. Running unsafely is the finding.

## The test that decides
```
key = os.environ["SESSION_KEY"]                 # stops: safe
key = os.environ.get("SESSION_KEY", "changeme") # runs with a known key: finding
key = os.environ.get("SESSION_KEY") or random() # runs, new key each start: a bug, not this
```

## Search
Use `search_repository` for each word, then `read_repository_file` around it. It matches exact text.

| Kind | Words |
|---|---|
| Fallback secrets | `getenv(`, `environ.get(`, `process.env.`, `?? "`, `:-`, `secret`, `changeme` |
| Built-in accounts | `create_superuser`, `seed`, `bootstrap`, `admin@`, `INSERT INTO users` |
| Fail open | `except:`, `catch`, `return true`, `skip_auth`, `if not configured` |
| Turned-off checks | `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify`, `algorithms: ["none"`, `csrf` |
| Debug | `DEBUG = True`, `debug: true`, `playground`, `traceback`, `actuator` |
| Too open | `origin: "*"`, `0.0.0.0`, `public-read`, `0777`, `AllowAny`, `permitAll` |
| Weak cryptography | `md5`, `sha1`, `DES`, `ECB`, `Math.random` near a token |

Look in `docker-compose*.yml`, Helm values, `.env.example`, Terraform and CI files as well as code. `scan_repository` with `semgrep` and `trufflehog` covers part of this.

## Follow each one
1. **Where is it used?** A fallback for a color does not matter. One for a signing key does.
2. **What does the real deployment set?** Read its deployment files. A default that is always replaced is hardening, not a flaw.
3. **What happens on error?** If the permission service is down or its answer cannot be read, is the request allowed?
4. **How is text turned into yes or no?** In many languages the text `"false"` counts as true. `DEBUG=false` may turn debugging on.
5. **What do empty and zero mean?** An empty allowlist may allow everyone; a timeout of 0 may mean forever; an empty key may still sign.

## Interfaces that invite mistakes
When the code is a library or shared helper, also ask:
- Can the caller pick a weak or missing algorithm?
- Does verification return false that callers forget to check, instead of raising an error?
- Are two similar arguments easy to swap, such as key and message?
- Is the safe choice the long way round?

If so, use `search_repository` for callers. One caller that made the mistake is a finding; none is advice.

## Confirm it live
Only when the rules of engagement allow it, and without a login attempt:
- Fallback signing key: check a token **from your own test account** against the known key, offline. A person does this. Do not forge a token for someone else.
- Debug output: one malformed request.
- CORS or an open listener: one request.

A built-in account is proven from the code and deployment files. **Do not try the login.** A person asks the client.

## What counts as proof
The line that sets the default, the line that relies on it, and evidence that the deployment does not replace it. Without the third, say "if unset".

## False positives
- Test fixtures, examples and documentation.
- A development-only file that is not in the deployed image.
- `md5` used for a cache key.
- `0.0.0.0` inside a container whose port is not published.
- A start-up check elsewhere that refuses the default value. Search for the default text itself.

## When to stop
Stop when each kind in the table was searched in code and in deployment files. State which deployment files you did not have.

## What to record
File, line and commit, the default, what it opens to whom, whether the deployment replaces it, and the fix: refuse to start. Mask real secrets.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
