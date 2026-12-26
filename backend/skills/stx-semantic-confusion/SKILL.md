---
name: Parser and normalization mismatches
description: Finds values that a check and a later component read differently, such as URLs, paths or email addresses. Use when a filter and its back end may disagree.
category: Web
keywords: [parser differential, canonicalization, IDNA, Unicode, email identity, double decoding, account collision, validator bypass]
roe_tier: active
version: "1.0.0"
---

# Parser and normalization mismatches

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
Two or more components read the same input, such as a proxy and an application, or a validator and a file system. Related skills cover single cases in depth: `homoglyph`, `dcp-web-hpp`, `dcp-web-smuggling`.

## The question
```text
check(value) passes  ->  value is decoded, normalized or rewritten  ->  component uses a different meaning
```

State what every component should agree on: which host, path, file type, account or handler.

## Map it
List each component in order, what it changes, and where the security decision is made. With source, find every decode, parse and normalize call, and what happens on failure. Without source, change one thing at a time and compare the replies.

## What to vary
| Area | Examples |
|---|---|
| Encoding | Once and twice encoded, mixed case |
| Path | `//`, `/./`, trailing slash, `;x`, a folder that shares a prefix with an allowed one |
| URL | User part before `@`, numeric addresses, trailing dot, fragment |
| Fields | Duplicate names, comma-joined values, empty value |
| Type | File extension against content type against actual content |

Pick only what fits the stack. Do not send malformed framing or very large bodies to a live service; use a lab copy.

## Email and account identity
An address is both a way to find an account and a place to send mail. Those two can differ.
- Compare case, accents, Unicode forms, internationalized domains and a trailing dot at sign-up, recovery, invitation and account linking.
- Danger sign: a loose lookup finds the account, and the message goes to the address as typed.
- Safe pattern: the message goes to the address stored on the account.
- Use only accounts and mail domains you control. A generic "email sent" reply proves nothing.

## Name fallback
When a file, template, package or command is missing, find out where the system looks next. For package runners, see `stx-npx-confusion`.

## Verify
- Show the exact bytes sent, what the check saw and what the later component used.
- Pair it with a control that differs at one point.
- Show the result, such as a protected page or a second test account. A difference in error text is not a finding.

## False positives
- Different errors with the same final decision.
- A difference that appears only in logs.
- A filter bypass where the application then rejects the request.
