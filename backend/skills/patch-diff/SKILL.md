---
name: Patch comparison for a target
description: Compares vulnerable and fixed releases to write a harmless check for the flaw. Use when a target's version has a fix but no public detail.
category: Source code review
keywords: [n-day, binary diffing, ghidriff, BinDiff, Diaphora, differential review, silent fix]
roe_tier: recon
version: "2.0.0"
---

# Patch comparison for a target

## When to use
A target runs a version with a published fix and no public detail, or a new release needs review for security changes. To look for the same mistake elsewhere, use `dcp-code-patch-diff`.

## Pin the versions
1. Get the target's version from evidence: `target_dossier`, `list_services`, a banner, or a build number in a script. Write down which.
2. `get_cve` and `search_exploits` first. If a public check exists, use that and skip the diff.
3. Pick the last vulnerable release and the first fixed one, adjacent if possible. A wide gap buries the fix.
4. Distributions backport fixes without changing the version. A package version such as `1.2.3-4+deb12u2` needs the distribution's own changelog.

## With source
1. `add_repository` for the public project, then `pull_repository` with `full_history`. The first pull waits for a person.
2. Oddjob has no diff tool. Pull one `ref`, read the files the advisory names, pull the other and read them again. For a large change, ask a person to run:

```
git diff --stat v1.2.3 v1.2.4
git log --oneline v1.2.3..v1.2.4 -- src/auth src/upload
```

3. Sort changed files by risk, not size. Two lines in a permission check matter more than two hundred in a page.

| Read first | Read last |
|---|---|
| Sign-in, permissions, sessions | Translations, styles |
| Parsing, file paths, uploads | Documentation |
| Query, command and URL building | Version numbers |
| A **removed** check or a new default | Test data |

4. A new test often holds the exact input that used to fail.
5. For each risky change ask: what could be sent before that is refused now, who can send it, and through which route? Follow callers with `search_repository`.
6. A fix may be partial. Check whether other callers reach the same code without the new check.

## With only binaries
A person does this on an isolated machine; Oddjob does not run these tools.

1. Get both builds for the same platform. Record hashes.
2. Compare the file lists first. Often one library changed.
3. Load both in Ghidra with symbols if the vendor publishes them, then compare with `ghidriff`, BinDiff or Diaphora.
4. Sort by similarity. Matches just below 1.0 are the candidates; 1.0 did not change. A new function called from a changed one is often the added check.
5. Discard compiler noise: register changes, reordered blocks and moved addresses.
6. Read the new branch. A new comparison before a copy points to a length flaw, a new call before a file open to a path flaw.

With a rea or Ghidra MCP server connected, the assistant can do steps 4 to 6. See `ghidra`.

## Write the check
- Choose a request where the two versions answer differently and nothing changes: an error text, a status, a refused character.
- Prefer a difference in the new check itself over one that triggers the flaw.
- Run it on a local copy of both versions first. It must say yes to the old and no to the new.
- `list_pocs` shows the format used here. A person approves anything beyond a read.

## What counts as proof

| Evidence | What you may say |
|---|---|
| Version only | "Likely affected, by version" |
| Check matches the old behavior | "Vulnerable behavior observed" |
| Impact shown safely | "Confirmed" |

## False positives
- A backported fix behind an old version number.
- The vulnerable feature is off or its module is not installed.
- A proxy answers in place of the product.

## When to stop
Stop if the changed code cannot be reached from the target's exposed routes, or no harmless difference exists. Record a version-based lead and say so.

## What to record
Both versions with hashes or commits, the changed function, the check, its result on both local copies, and its result on the target.

Method drawn from secskills (trilwu/secskills, commit ca53957, MIT) and rewritten for Oddjob. See LICENSE-THIRD-PARTY.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
