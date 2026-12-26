---
name: Supabase application testing
description: Tests row level security, database functions, storage, realtime channels and leaked secret keys in Supabase. Use when an app calls supabase.co or its API.
category: Platforms and frameworks
keywords: [RLS, PostgREST, "service_role", anon key, "sb_secret", "pg_graphql", Edge Functions, GoTrue]
triggers:
  - fingerprint:supabase
roe_tier: operator-go
version: "1.0.0"
---

# Supabase application testing

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
The front end talks to `<ref>.supabase.co`, or to a self-hosted copy with `/rest/v1`, `/auth/v1` and `/storage/v1` paths. Confirm that the Supabase project belongs to the customer and is in scope before you send anything to it.

## Identify
- Find the project reference and keys in the script bundles: `search_web_assets` for `supabase`, `sb_publishable_`, `sb_secret_` and `eyJ`.
- A publishable or `anon` key is meant to be public. A `sb_secret_` or `service_role` key bypasses row level security and must never reach a browser. File one with `add_secret_finding`; do not use it to read data.
- A secret key refused in a browser is not revoked. The browser check reads the user agent only.
- Services: `/rest/v1/<table>`, `/rest/v1/rpc/<function>`, `/graphql/v1`, `/storage/v1`, `/realtime/v1`, `/auth/v1`, and Edge Functions.

## What to test
Use the anonymous key plus two test accounts, A and B. Write only to rows and files that those accounts created.

### Row level security
- Read the same table as anonymous, A and B, with `limit=1` and a count header. Different users should see different rows.
- Check every verb. Policies often cover SELECT and forget INSERT, UPDATE or DELETE.
- Ask for another tenant's rows by filter: `?org_id=eq.<B's org>` while signed in as A.
- As A, update B's test row, and create a row that names B as its owner.
- Embedded relations (`select=*,profile(*)`) can return a related table whose policy is missing.

### Database functions
- A `SECURITY DEFINER` function runs with its owner's rights and skips the caller's policies. Call each one with B's identifiers while signed in as A, and with only the anonymous key.
- With source, check that it uses `auth.uid()`, not a supplied user ID, and sets a fixed `search_path`.

### Storage, realtime and GraphQL
- List and read buckets without a session, then as A for B's test file.
- Check that a signed URL covers one object only and expires.
- Subscribe as A to a channel that should be private to B.
- Compare GraphQL and REST for the same user and data; rules can differ.

### Edge Functions
- Passing the platform check with a publishable key does not prove a signed-in user. Test whether the function checks identity before it uses a privileged client.
- `verify_jwt=false` is not a flaw by itself: a webhook may check its own secret.

## Verify
Show two requests that differ only in identity, and the response that proves access. Mask personal data. For a write, read the test row back and then restore it.

## False positives
- Tables that are public by design.
- An empty list with status 200: the policy worked.
- A publishable or anonymous key in the bundle.
