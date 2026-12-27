---
name: Web backdoors in source code
description: Looks for planted web shells and altered files in a site's code, and tells them from ordinary code. Use when a site may already be compromised.
category: Source code review
keywords: [web shell, webshell, compromised site, malicious plugin, integrity]
roe_tier: recon
version: "1.0.0"
---

# Web backdoors in source code

## When to use
You have a copy of a site's files and suspect that someone was there first: an unknown file, a strange redirect, a plugin from an unofficial source, or an exposed `.git` with odd commits. This looks for planted code. For ordinary flaws, use `code-audit`.

## Tell a person early
A real backdoor means an incident, not a finding to finish. As soon as one looks likely, tell a person, who tells the client. Do not open, call or remove it on the live site: that alerts the intruder and destroys evidence.

## Never run it
Decode by reading. Do not run the file, change `eval` to `echo` and run it, or paste it into an online decoder.

## Step 1: compare with a clean copy
This finds more than any word search.
1. Identify the product and exact version.
2. `add_repository` and `pull_repository` for the official release at that version.
3. Compare directories with `list_repository_files`. Files only in the site's copy come first, then different sizes.
4. A person with both copies can run `diff -rq clean/ site/`, or the product's own check, such as `wp core verify-checksums`.

With history, ask a person for `git log --diff-filter=A --name-only`, and look at commits outside the usual authors and hours.

## Step 2: look in the wrong places
- Code in upload, cache, image, font or temporary directories
- Names such as `wp-conf1g.php`, `.thumbs.php`, `image.php.jpg`
- `.htaccess`, `.user.ini` or `web.config` that make another file type run, or load a file before every page
- Must-use plugins and drop-in files that do not appear in the administrator's list
- One long line at the top or end of a normal file

## Step 3: search for the pair
One word proves little. Look for **input from the request** joined to **something that runs it**.

| Language | Runs code | Input |
|---|---|---|
| PHP | `eval(`, `assert(`, `system(`, `create_function`, `$f(` | `$_POST`, `$_REQUEST`, `$_COOKIE`, `php://input`, `HTTP_` |
| ASP.NET | `Process.Start`, `eval(`, `Assembly.Load` | `Request[`, `Request.Form` |
| JSP | `Runtime.getRuntime`, `defineClass` | `getParameter`, `getHeader` |
| Node, Python | `child_process`, `exec(`, `vm.run` | `req.`, `request.` |

Use `search_repository` for each. Then search for hiding: `base64_decode`, `gzinflate`, `str_rot13`, `chr(`, `\x65\x76`, and strings joined letter by letter. `scan_repository` with `semgrep` finds some too.

A shell may live in the database or in memory only. A clean file tree does not clear the site: say so.

## Step 4: decide

| Planted | Ordinary |
|---|---|
| Not in the official release | In the official release, same contents |
| Request value reaches execution | Fixed or internal value |
| Password check on an odd parameter | Normal sign-in |
| Hidden for no reason | Licensed product encoded by its vendor |
| Dates or owner differ from its neighbors | Matches the deployment |

You need the first row and the second for "backdoor". Without them, write "suspicious" and what would settle it.

## False positives
- Template engines, cache files and test tools that use `eval`.
- Encoded data such as fonts and images.
- Commercial plugins with encoded license checks.
- An administrator's own file manager. Ask; it is still a risk.

## When to stop
Stop after every file that differs from the clean copy is explained, or as soon as a person takes over the incident.

## What to record
Path, hash, first commit or date, the decoded meaning, how it is called, and what it could do. Mask passwords in it. List its look-alike names and parameters so the client can search its logs.

Method drawn from secskills (trilwu/secskills, commit ca53957, MIT) and rewritten for Oddjob. See LICENSE-THIRD-PARTY.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
