---
name: oddjob-reports
description: Write and revise customer-facing security reports in Oddjob. Use a report type's rules, keep internal tooling out of the text, attach the evidence the report relies on, lint before sharing, and export a zip the customer can open.
---

# Reports

A report in Oddjob is Markdown you write, held under a **report type**: the
rules it follows, with the files it depends on stored beside it. You can write
it manually or start from a source-driven draft. Oddjob does not publish
anything: it keeps the versions, checks what must not leave, and packages the files.

Choose the task before loading anything else:

- **Draft from sources** — use `pack_index` to get the selected report type's
  revision ID (`latest_revision_id` for its latest revision). Call
  `report_create` with `pack_revision_id` and the explicitly selected
  `finding_ids`, defensive `text` notes, or both. Do not send raw evidence,
  credentials, commands, reproduction steps, or unrelated conversation context.
  The drafting model has no tools. The result is unshared and needs review:
  check its claims against the selected sources, fill gaps only with supported
  facts, and lint it. If the type became unavailable, ask which revision to use.
- **Start a report manually** — read the report type's `template.md` and
  `voice.md` first, then write into the template.
- **Revise a report** — read the current revision, decide what changes, and
  save with the revision you were given (`expected_revision`). Never work
  from memory of an older revision; a save built on a stale one is refused,
  and that refusal is protecting somebody else's edit.
- **Attach evidence** — `report_attach` for a screenshot or a companion
  file. Images are re-encoded to drop EXIF; SVG and files that fetch a
  remote URL are refused.
- **Before sharing** — `report_lint`. A shared report is a disclosure, so
  the lint is not advisory there. Fix every `error`.

## Writing the report

### Lead with the consequence

The opening sentence should be useful alone: what the weakness or the actor's
capability is, on which system, and what it means for the customer. The
mechanism comes after. A reader who stops after one line should still know
whether to keep reading.

Say what the evidence establishes and stop there. A metadata flag saying
Create/Update/Delete is not a demonstration that anything was deleted. A
scoped test is not a statement about the whole estate. "Could not determine"
is a third answer, not the same as "absent", and collapsing it into "absent"
is how a finding is missed.

### Keep the proof beside the claim

Put the decisive excerpt, screenshot or captured field next to the sentence
it supports, and say what was compared against what. Points at the complete
record where one was supplied, with a locator a customer can open. A hash, a
status code or a count on its own rarely proves access.

State the proof boundary once, near the claim: "write and delete operations
were not tested live" is better than a stack of qualifications. Do not repeat
the same disclaimer under every heading.

### Format

- Use the report type's required headings, in their order. They are the customer's
  structure, not a suggestion.
- Connected paragraphs for explanation, tables for facts and tracking,
  numbered steps for procedures. A bold label per paragraph is not structure.
- Plain punctuation and ordinary words. Prefer full stops and commas to
  em dashes, typographic quotes, arrows and decorative separators.
- Preserve exact identifiers, URLs, request fields, status codes, ports,
  versions, CVEs and dates. Approximate scale only with an honest unit and
  basis ("~1.7k hostnames"), never a decisive number.
- Omit optional metadata and headings with nothing under them.

### Severity

Attribute the rating to whoever proposed it, and keep the customer as the
owner of the final decision. Never make a rating high by default because an
example was. If scoring is required and the inputs are not supported, say
which input is missing instead of guessing a vector.

## What must not appear

The reporter refuses these and so should you, before it has to:

| Rule | Example of what it catches | Why |
|---|---|---|
| `oddjob-reference` | the tool's own name, an API key it issued | the customer has no way to resolve it |
| `internal-id` | `finding 123`, `VULN-12` | our ids mean nothing outside our database |
| `internal-url` | `/api/reports`, `/api/projects` | names our surface area, unusable by the reader |
| `internal-host` | `localhost`, `10.0.0.0/8` addresses, `.internal` | the operator's network, not the target |
| `token`, `password`, `private-key`, `connection-string` | live credentials pasted from a capture | it is now in the customer's file |
| `remote-image` | `![](https://…)` | the file does not load offline, and opening it contacts someone |
| `unresolved-link` | `[see](images/missing.png)` | a broken link nobody notices until the customer opens it |

The check runs on a normalised copy of the text: unicode is folded, HTML
entities and percent-escapes are decoded, and invisible characters are
dropped. Obfuscating a hostname does not get it past the rule. Redact a
secret as a described redaction (`Authorization: Bearer <redacted>`) and say
it was redacted; do not silently shorten it into something that looks real.

## Standalone output

Everything you need must travel with the report. If you cite a file, attach
it with `report_attach` and link it by its path (`images/shot-01.png`). A
companion file goes in `companion/`; it is stored for download and never
executed. The export is:

    report.md
    images/…
    evidence/…
    companion/…

That directory is the deliverable. It must open, read and make sense with no
Oddjob, no database and no network connection. A command that only works
against our API is not evidence a customer can use.

## Report types, and the revision a report follows

A report type carries `template.md`, `voice.md`, the required sections, the
severity labels and the language. Its content is versioned, and a report pins
one revision. Moving a report to a newer revision of its type is an explicit
upgrade; it does not happen because somebody edited the type. Before editing a
report type, read its usage: the reports pinned to it are listed, and none of
them change until they are upgraded.

The built-in **Individual Finding** and **Daily Status** report types are
read-only; clone one into a project to change it. Ships-no-examples: an example carries a
real engagement's facts, so worked examples belong in a project's clone, not
in the product.

## Sharing

Sharing records that a revision went to somebody, with the recipient label
and the channel. It does not send mail or post to Slack. The report's state is then
`Shared`, and becomes `Changed since shared` the moment it is saved again --
which is the fact that matters: the customer holds a copy that is now out of
date. Download (plain, or AES-256 under a password you are asked for each
time and which is never stored) is refused while the lint has errors.

Archiving takes a report out of the working list; it deletes nothing. Older
reports made by the retired generator are in the Archive as history and
cannot be edited or regenerated.
