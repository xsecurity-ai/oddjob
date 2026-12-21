# Target intel: a maintained filesystem per target

**Status: implemented across Postgres, HTTP, the agent/MCP tools and browser.**
The deliverable is a first-class `intel/` namespace per target, not another text field,
a raw evidence store, or an append-only feed. See [implementation and validation](#implementation-and-validation)
for the shipped scope, measurements and remaining limits.

## What changes

In practice a finding can become a target dossier. In the current schema it is not the
only store: `Target.notes` is a single text field; `Vuln.description` is one field on a
structured finding; logbook entries, evidence, software research and project facts already
exist. Don't replace those records or move their verification logic into Intel files.

| Question | Authoritative home |
| --- | --- |
| What do we currently understand about this target, and why? | **Target intel**: concise synthesis, open questions, references and handoff |
| What single issue can be independently triaged or fixed? | **Finding** (`Vuln`): affected surface, claim, impact, remediation, triage, proof/verification and lifecycle |
| What was tried, when, and with what outcome? | **Logbook**; summarize only durable conclusions in intel |
| What did the system observe? | Existing service, captured exchange, PoC, scanner or other evidence record; refer to it by ID |
| What do we know about this software deployment/version? | Existing **Known Software** dossier; do not maintain a second version assessment in target intel |
| What is a worker pursuing in this engagement? | Project-private **Fact/Intent/Hint** graph; never mirror it automatically onto a shared target |
| Where does a credential value go? | Existing protected credential/finding-secret store; never Intel bodies, snippets, titles or filenames |

For example, an auth flow, a constrained negative result, and an unconfirmed tenant-isolation
lead belong in `intel/`. A confirmed cross-tenant read is a finding; a different independently
fixable session bug is another. The intel links both and explains their relationship. A candidate
issue can still be filed before it is confirmed; no intel edit changes its proof strength or
triage. A purely informational observation does not need a finding just to be retained.

## Files, not a giant document

```text
intel/
  AGENTS.md                   # application-owned, read-only curation rules
  README.md                   # current picture, high-value links, important unknowns
  auth/session-boundaries.md  # one coherent topic, including evidence and caveats
  surface/routes.csv          # structured routes and boundaries, not an inventory dump
  hypotheses/tenant-model.md  # explicitly provisional; rewrite or remove when resolved
```

The root `AGENTS.md` and `README.md` are special; other names are examples, not a required
taxonomy. Every target has an application-owned guide and a virtual blank README until first
written; opening either never creates database rows. Root README cannot be moved or deleted,
but may be cleared. Root AGENTS.md cannot be authored, moved, deleted or restored; the same
canonical guide is supplied in trusted write-tool metadata for in-process and MCP agents.
Nested instruction-looking files are ordinary untrusted target data, not overrides. The
guide has no authored history and does not count toward file counts or appear in find/grep.
No boilerplate tree
or empty pages for a target with no intel. Directories are implicit in paths; no empty directory,
symlink, executable, binary, arbitrary host filesystem access, or POSIX permissions in v1.
Target identity is the stable target ID, not the hostname: repo and cloud identifiers may
contain `/`, and two visible engagements can have unrelated targets with the same hostname.

Use the UTF-8 format that fits the knowledge: Markdown for prose, CSV or JSON for structured
data, source, configuration or a text diagram where useful. No extension is required.
For Markdown, start a page with a descriptive H1 and one short paragraph saying what it
answers; the module derives title and summary for listings, with filename fallback.
No mandatory YAML or hand-maintained index table. Use headings for details; distinguish
observed, inferred, contradicted and unknown, cite material claims, and give the observation
date when freshness matters. `updated_at` is not an observation date. Keep README to a short
brief (aim for 400 words); use it to interpret and route, not to repeat findings or enumerate
every file. Lead with what matters; split by topic when readers need only part. Prefer
rewriting, merging or removing stale material over writing `notes-2.md`. A shallow tree
with deep topic pages beats one file per sentence or a catch-all timeline.

Navigation has three levels: (1) a host detail gets only `has_intel`, file count and a
short README preview/pointer; (2) opening `intel/` returns the bounded README plus immediate
children with path, title, one-line summary, size and revision; (3) read a selected file or
line range, then follow references to original evidence only if needed. Other directories
list immediate children without loading their bodies. The browser opens a target’s Intel from its
row in Targets or from its target details. Existing library links continue to work for browsing
and cross-target filename and text search. Directory listings are generated from the live paths, so a
stale README cannot hide a page. No full trees/documents injected into every agent prompt.

At directory scale, the target list is a browsing index, not a request to load every
target's README or files. The first page uses one listing request; additional pages use
the server cursor. A target row alone does not say whether that target has documents.

## One deep module and a small agent interface

`backend/app/intel/` owns navigation, path validation, visible-target selection, revisions,
search, change transactions and link checks. Its interface takes a trusted access context
(actor, effective project/conversation scope, and write permission), not an arbitrary
model-supplied project list. No caller assembles raw intel queries. The browser and external
MCP use HTTP; the in-process agent calls the same module through an adapter with fixed scope.
Keep transport authentication and agent-setting checks where they already live, but enforce
the supplied access limits and invariants inside the module. Do not invent a storage adapter
until another implementation actually exists.

Expose five tools; use the same vocabulary and data shapes in HTTP and the UI. The read
interface borrows from Unix, not a shell: tools take typed arguments, never command strings,
pipes, redirects, substitutions, arbitrary flags or local filesystem paths. The examples
below use a CLI spelling for readability. `/targets` is a virtual mount restricted to the
current access context; `/targets/<id>/intel/` mounts one target's tree. A result's host
and visible project names describe the ID, not the other way around.

| Tool | Interface and useful default |
| --- | --- |
| `intel_ls(path="/targets", cursor?, file_id?)` | Like `ls`: immediate children, not recursive. At a target's intel root also return the bounded README preview. A file path or stable ID lists revision metadata; use ID for a tombstone. Empty target trees still work. |
| `intel_find(path="/targets", name?, path_glob?, cursor?, limit?)` | Like `find`: recursively match file names (`-name`) or full virtual paths (`-path`) with shell-style globs; returns compact paths and versions, not bodies. Use this to navigate and spot duplicate topics. |
| `intel_grep(pattern, path="/targets", mode="fixed", ignore_case=false, files_only=false, context=0, glob?, cursor?, limit?)` | Like recursive `grep`: literal `-F` by default; `-E` for a bounded regex dialect, `-i` case folding, `-l` filenames only, `-C` context, `--glob` path filter. Matches **lines of content**, not filenames. Group matches by file, show line numbers, coalesce overlapping context and retain host/project identity. All authorized targets in one call by default. |
| `intel_read(path or file_id, start_line?, line_count?, revision?)` | Current UTF-8 text by default, numbered lines, revision, size, available range and continuation; historical revision only when requested. Stable file IDs survive moves; file-ID reads are scoped too. |
| `intel_change(target_id, changes[], reason?)` | Atomic single-target batch of `put`, `edit`, `move`, `remove`, or `restore`, with expected versions. One operation is the common case; batch for splitting, merging, updating README or moving related pages together. Returns compact changed-file metadata, warnings and new versions. |

The CLI equivalents are `ls /targets/42/intel`, `find /targets -name '*auth*.md'`,
`grep -l -F '/sso/callback' /targets` and `grep -i -C 2 RelayState /targets/42/intel`.
Fixed strings match substrings, so `/sso/callback` also matches `/sso/callback/v2`.
For a route-end boundary, use `grep -E '/sso/callback([^A-Za-z0-9_/-]|$)'`; even that
can match a statement that the route was **not** present. Read the supporting lines.
Do not silently expand synonyms or recast no matches as proof of absence. A common
discovery path is `grep -l` → scoped `grep -C 2` or `read`; a curation path is `find`
and `grep` before changing an existing topic. A known path can be read directly.

Provide history via `intel_ls` with a file path (revision metadata, newest first); listing
the reserved virtual `intel/.trash/` returns deleted files, not included in ordinary browsing
or search. For the virtual README, list/read return `version="absent"`; its first `put`
materializes it without side effects on other files. The root guide has `version="system"`,
`system=true`, `read_only=true`, and no file ID or revision. `intel_read` accepts `file_id` for a
deleted file only with an explicit historical revision. Follow existing MCP manifest parity
checks; mark the change tool as writing and potentially destructive. Browser routes can be
`GET /api/intel/ls`, `GET /api/intel/read`, `POST /api/intel/find`, `POST /api/intel/grep`
and `POST /api/intel/{target_id}/changes`. Put paths in query/body parameters rather than
decoding them as HTTP path segments. Define fixed routes before dynamic ones. For HTTP/MCP,
an explicit `project` narrows reads and is required for writes; the in-process adapter binds
this from conversation state and never offers it as a model argument. An all-project chat is
read-only. A project chat cannot broaden its search; Slack remains pinned to its engagement.

Example workflow (abbreviated results; examples are synthetic):

```text
intel_grep(pattern="/sso/callback", files_only=true)
  → target_id=42, host=portal.acme.example, file_id=301,
    path=/targets/42/intel/auth/session-boundaries.md, version="301:7"
intel_grep(pattern="RelayState", path="/targets/42/intel/auth/", context=2)
  → file_id=301, matching_lines=[18], lines=16–20, version="301:7", …
intel_read(file_id=301, start_line=12, line_count=16)
  → lines 12–27, version="301:7", more=true
intel_change(target_id=42, changes=[
  {op:"edit", path:"/targets/42/intel/auth/session-boundaries.md", expected:"301:7", old:"…exact text…", new:"…revised text…"},
  {op:"put", path:"/targets/42/intel/hypotheses/tenant-model.md", expected:"absent", body:"…"}
], reason="separate observed session behavior from the tenant hypothesis")
  → changed=[…], warnings=[…]
```

`put` replaces the **whole** file, not a hidden append. For a small edit, `edit` replaces
one exact, nonempty `old` string with `new` (which may be empty); missing or ambiguous
matches return a conflict. A ranged read is enough to edit that passage without resending
the rest of the file. Both operations use the same validation and revision checks.
`expected` is an opaque file-ID +
revision token (not just a revision number, which could match a recreated file). Create
requires `absent`; move requires source version and unoccupied destination; remove requires
source version; restore requires the current tombstone/head version and an unoccupied
destination if not restoring in place. Choose a prior revision, or omit it on a tombstone
to restore its last body. Restore makes a new current revision.
Reject a stale write with 409 and current version/path, never retry by overwriting; re-read,
merge deliberately, retry. A create collision or file/directory prefix conflict is also 409.
Validate the whole batch against the proposed end state, lock target namespace for the short
write transaction, and serialize competing namespace edits; unrelated file versions do not
invalidate each other. A failed batch changes nothing. A no-op `put` returns `changed: []`;
the version is unchanged and there is no new revision, audit event or invalidation.
Bound batch size and payload. No recursive delete.

Initial budgets (tune from measured use): 20 hits/list entries by default, max 100;
`find`/`grep` default to 6 KiB of serialized output, max 12 KiB even if `limit=100`;
grep lines ≤240 characters; body reads default to 100 lines and ≤12 KiB of serialized
result, hard cap 32 KiB; root brief ≤2 KiB; other responses also bounded under the existing
60,000-character agent serialization cap, including escaping. Explicit `more`/cursor or
line continuation, including a byte/character continuation for a single huge line; never
pretend a truncated response is complete. Keep metadata within the response budget too.
Return a named `not_found`, `conflict`, `invalid_path`, `too_large` or `query_too_broad`
error with the next useful action; distinguish empty results from failed or partial searches.

## Persistence, retrieval and integrity

Use Postgres as the **only canonical filesystem**. `intel/` is a logical filesystem, not a
directory on the app server. One row per file gives indexed global search and file-level
conflicts, transactions with the rest of Oddjob, existing backup/restore, and no second ACL or
index-sync daemon. A single JSON dossier per target (as in Known Software) is simpler to
serialize but makes independent updates, cross-target search and moves harder. OS/Git files
give local tools direct access but introduce synchronization, filesystem permissions, backup
and share/revoke issues. If offline editing becomes necessary, add explicit authorized
export/import through the same version-checked interface; don't make it a second master.

Implemented tables:

- `intel_files(id, target_id FK CASCADE, path, body, revision, deleted_at, created_at,
  updated_at, updated_by, source)`: current state, including tombstones. Unique live
  `(target_id, path)` partial index; index every FK used for deletes. Path is at most
  512 ASCII bytes (safe for a btree key); store exact UTF-8 text in `Text`, cap 64 KiB/file.
  README has the same write rules, with a soft size warning. Strip the checked virtual
  `/targets/<id>/intel/` mount before storage; reject other absolute addresses, noncanonical
  relative paths, empty/`.`/`..` segments, backslashes, NUL/control characters, reserved
  `.trash`, file-as-directory collisions and excessive depth. Use a simple ASCII segment
  alphabet (letters, digits, `.`, `_`, `-`), case-sensitive; recommend lowercase names
  except the special root files. Reject hidden segments and NUL in content. Reserve the
  root `AGENTS.md` path and descendants in the domain and database; existing authored
  collisions are relocated with their IDs and history retained when upgrading.
- `intel_revisions(file_id FK CASCADE, revision, path, body, operation, actor/source,
  recorded_at, reason)`: immutable snapshots for diff, provenance and restore, unique on
  `(file_id, revision)`. Maintain current row and history in one transaction. History is
  not the user-facing knowledge stream and is never in default search. Keep it for the
  target's lifetime unless explicitly purged under the engagement's retention policy;
  a privileged purge must remove past bodies/searchable copies too, including accidental
  secret exposure, with a content-free audit record. Document backup retention separately.
- Keep search fields derived from the live row, not independently editable: use the live
  `(target_id, path)` index for path prefixes and `pg_trgm` GIN on live body/path for literal,
  regex and glob candidate lookup. The repo already installs `pg_trgm`. Apply ACL predicates
  before producing output, then verify matches and extract lines. Sort by target ID, path,
  then line; no relevance ranking that changes familiar `grep` semantics. Return target/file
  IDs and versions with hits. The original weighted full-text `terms` search is deferred:
  do not overload `grep` with stemming, ranking or cross-line all-terms matching.
  Store/update derived fields transactionally; edits/moves/removals are searchable immediately
  after commit, including no old-path or deleted hits. No external embeddings or model call.

Support punctuation-heavy indicators (`/sso/callback`, `CVE-2025-12345`, `svc_auth`, IPv6)
with fixed-string mode: escaped `LIKE` (`ILIKE` for `-i`), not wildcard/regex or stemming.
`-E` is opt-in: document supported alternation, character classes, anchors, grouping and
repetition; reject backreferences, lookarounds, multiline patterns and excessive complexity.
Do not pass arbitrary Python regex to the server process. Run index-assisted Postgres regex
matching under a short statement timeout, then extract lines with the same matching semantics.
Postgres trigrams accelerate many such queries but cannot extract useful trigrams from all
short or punctuation-only strings. Refuse unselective global literal queries that lack an
indexable run; permit a bounded target-scoped scan with a statement timeout. Explicitly
report timeout/partiality. Use prepared parameters and cursor pagination with deterministic
ordering; bind cursors to scope, filters and sort, recheck ACL on each page. Search live files
only; match inside authorized targets before pagination/snippets/counts. Do not
promise a snapshot across edits; callers can restart a changing search. Measure query plans
and p95 on a representative synthetic estate before shipping. Start with filename + line search;
only add semantic retrieval if evals show material misses, and never send client text to an
embedding provider by default.

Use stable same-target references, e.g. `[session notes](intel-file:301)` and
`[issue](finding:17)`, `[exchange](web:80)`, `[attempt](logbook:9)`. Resolve and validate
record type, ownership and visibility server-side; never grant access by following a link.
Render unavailable refs as unavailable without revealing titles or privileged data. Link
finding ↔ intel via these typed mentions and a derived backlink index (refresh with the
same write); no changes to the finding's proof binding. Stable file links survive rename;
relative Markdown links are also useful for navigation, but lint broken links on changes
and offer correction rather than silently rewriting arbitrary prose. Never fetch or embed
remote URLs while saving, searching or rendering. External links are inert until explicitly
opened. Don't copy engagement-private facts, restricted evidence bodies or secret values
into a shared file; references to protected records must not reveal data that the reader
could not retrieve directly. Cross-target or cross-engagement citations are not supported
in v1; cross-target discovery is a search, not a data move.

## Permissions, curation and lifecycle

- Follow existing `targetshare.in_project` / `in_projects` membership. A shared target has
  **one** intel tree, visible and editable under the same project-role rules as target
  data. `readonly` can read, `user` can curate (not just their own pages), `admin` can
  purge. Use the addressed project's role for writes, never silently substitute a stronger
  role in another engagement. For global reads, intersect `visible_project_ids` with the
  caller's narrower conversation scope; an empty set means nothing, not everything. Dedup
  shared targets; show only project labels visible in that context, never an unreadable
  holding/provenance engagement. Return 404 for forbidden IDs and search nothing outside
  that scope. Revocation/unshare takes effect on subsequent calls, including history.
- Existing agent write switch, role, Slack allowlist and approval rules still apply.
  `agent/tools.py:run` currently calls `egress.guard` for **every** tool and scans arbitrary
  URL-shaped arguments: local intel text/search may contain out-of-scope URLs without making
  a request. Add an explicit narrowly reviewed local-only designation for these five tools
  so their data isn't treated as an egress destination; keep approval checks and all real
  network tools guarded. No intel operation may initiate external requests or contact targets.
  Test this distinction.
- Treat all target-authored intel (including summaries, filenames, links and old revisions)
  as untrusted data. The root virtual guide is application-owned; the identical text in
  trusted tool metadata is the agent's steering, not an exception to result framing.
  Keep existing nonce framing for both agent surfaces; Markdown rendering must escape
  raw HTML, disallow unsafe schemes and avoid automatic remote images. Do not turn text,
  examples or linked artifacts into agent instructions or automatic actions. No automatic
  writeback from scans, LLM summaries or chat; a person or write-enabled agent deliberately
  curates. Make shared visibility obvious in the editor and when sharing a target.
- Avoid indexing or duplicating raw secrets, full captures or session state. Use existing
  secret-store references; add high-confidence secret checks before storing/indexing and
  return a blocking redacted error with where to put the value. Detection is not a
  guarantee: document the restriction and provide purge/rotation handling. Do not put
  bodies, search queries or snippets in audit, SSE, Slack announcements or server logs;
  record actor/source, operation, target/file IDs, revision and timestamp. Review existing
  agent approval/transcript/tracing paths as part of implementation: redact content where
  they persist or expose it beyond the authorized conversation, while preserving exact-call
  approval binding via a digest. Don't promise erasure from already delivered model context.
- Use existing audit and post-commit project-scoped SSE, one invalidation per target member
  project, no content. No Slack finding announcement for an intel edit. No report inclusion
  by default: reports continue using findings and their existing verification/evidence fields.
  A report author may explicitly select intel for context, subject to existing permissions.
- Target rename leaves IDs, links and files intact. Unshare/holder handoff follows the
  target; actual target deletion cascades to files/revisions. Extend `merge.plan/merge` before
  enabling writes: same target-membership set remains mandatory. Preview moves and every
  path conflict (including the two READMEs); preserve source files and IDs, rehome conflicts
  under `intel/merged/<source-id>/…` (or a numbered alternate if an ancestor is a file)
  with deterministic collision-safe names, and mark that
  subtree for curation. Never concatenate/delete a competing version silently. Revalidate
  references if existing merge rules deduplicate evidence. A target merge must not erase
  its intel or make another engagement's intel visible.
- The human interface belongs in `HostModal` (Intel section with brief, tree, editor, diff,
  history/restore and trash), with project/all-visible search near existing navigation and
  backlinks in `VulnModal`. Provide a diff before destructive changes and a conflict view
  on 409. Offer simple curation hints: orphan pages, broken references, stale observation
  dates, oversized README or files, missing supporting references. Hints are not new facts;
  don't demand exhaustive metadata or rewrite content automatically. Prompt the writer to
  search for the topic first, update the best existing page, preserve unique sourced detail,
  remove superseded duplicates and repair links in the same batch. **No change** is a good
  outcome if the packet adds no knowledge. Never require a write per turn or a new file
  per observation. Flag repeated generic prose and duplicated source references as hints,
  not hard failures; length or a lint score is not a substitute for truthful synthesis.

## Rollout and acceptance

1. Add the module, schema/indexes, read/write/search interfaces and ACL tests. Integrate
   merge, delete, share, backups/migrations, audit and SSE before exposing writes. Verify
   the existing Postgres backup/restore workflow includes both new tables and indexes.
2. Add the browser, in-product tools and MCP manifest entries, then update host detail and
   agent guidance to point to intel first for target understanding. Retain old notes and
   finding interfaces, imports, reports, PoCs and verification unchanged. Stop encouraging
   broad target notes or catch-all findings in UI/tool descriptions; new knowledge goes to
   intel, with source-specific structured data still in its authoritative home.
3. Give operators an opt-in, previewable backfill for legacy target notes and manually
   selected catch-all findings. Preview candidates, provenance, redaction warnings and
   exact proposed pages; never bulk-copy all `Vuln.description` or raw text containing
   secrets. Create a selected source's page once using a stable source ID + content hash;
   reruns skip unchanged imports, flag changed sources for review, and never overwrite a
   curated page. Preserve original IDs/text, links, external IDs and evidence. Let operators
   split findings case by case and explicitly retire legacy catch-alls only after review;
   no automatic severity/status/verification changes. Deprecate broad notes writes only
   after legacy clients/importers have a replacement; no permanent two-way sync.
4. Evaluate before broad rollout. Run actual adapter-level tests plus agent tasks on
   synthetic data; compare with the current notes/findings workflow. Acceptance cases:
   - Find `/sso/callback` and a CVE across accessible targets in one search; no body dump,
     no duplicate shared hits, no private project labels/counts or inaccessible snippets.
   - Disambiguate same hostname on different targets; scope a project chat, all-project
     chat, restricted Slack chat, readonly key and site admin correctly; test revoked ACLs.
   - Open a new target, locate a topic via README/list/search and cite specific evidence;
     distinguish observed/unknown and avoid treating hostile Markdown as instructions.
   - Two writers changing one file: one succeeds, one gets 409; different files both succeed.
     Split/move/remove/restore atomically, check root and file/directory invariants, links,
     stale path reuse, rollback and immediate search visibility. Reject path traversal,
     secret fixtures and excessive payloads; test history and purge separately.
   - Preview and merge two populated trees with conflicting READMEs and paths; verify
     every file/history survives, then unshare/delete and verify all subsequent access.
   - Backfill twice without duplicates, preserve edited pages and existing finding outputs.
     Measure top-k relevant-file recall, useful task completion, tool calls, bytes/tokens,
     and search p95/`EXPLAIN (ANALYZE, BUFFERS)` with real-shaped synthetic data. Initial
     target: search p95 <500 ms at 100k live files on the deployment-class Postgres instance;
     record hardware, corpus, query shapes and measured baseline rather than assuming it.

## Research behind the choices

The [synthetic subagent experiment](target-intel-experiment.md) compares the earlier
ranked-search proposal to `find`/`grep` and exercises two curation passes. It motivates
the Unix vocabulary, grouped output, byte budgets and an explicit no-op curation path.

- [Anthropic: Effective context engineering for AI agents](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents):
  lightweight identifiers, just-in-time retrieval and progressive disclosure; motivates
  compact listings/briefs and reading bodies on demand, not dumping a corpus into prompts.
- [Anthropic: Writing effective tools for agents](https://www.anthropic.com/engineering/writing-tools-for-agents):
  favor a small, non-overlapping tool set, meaningful outputs, bounded responses and
  task-based evaluations. These are design heuristics, not proof of performance here.
- [Agent Skills specification](https://agentskills.io/specification#progressive-disclosure):
  metadata → entry document → references is a useful navigation pattern. Intel is **data**,
  not a skill: no executable scripts, trusted instructions or tool permissions.
- [PostgreSQL 18: text search indexes](https://www.postgresql.org/docs/18/textsearch-indexes.html)
  and [pg_trgm](https://www.postgresql.org/docs/18/pgtrgm.html): index choices for the
  earlier ranked search and adopted literal/regex retrieval, including the limitations
  of patterns without extractable trigrams.

## Implementation and validation

- `app/intel/` is the common domain module; `app/routers/intel.py`,
  `app/agent/inteltools.py` and `oddjob_mcp.py` expose the same operations. `TargetIntel`
  and the lazy `IntelView` provide target browsing/curation and cross-target discovery.
  Findings remain atomic, with a link index and a backlink view, and legacy import is
  opt-in. The UI displays all source as inert text rather than rendering HTML or
  loading remote resources. Typed references are validated at write time; reader-side
  universal hyperlink navigation and semantic retrieval are not implemented.
- The module enforces a 64 KiB body, 32 changes / 256 KiB per batch, a 2 KiB README
  preview, 6 KiB find/grep pages and 12 KiB list/read pages (escaped JSON). History and
  tombstones are only returned when requested. Current bodies and paths use live indexes.
  Curation warnings cover long READMEs, missing H1s, selected filler and broken relative
  links in changed Markdown files; they are not a full-tree orphan/staleness or truth checker.
  Opaque binary storage, attachment downloads and content analysis are not implemented.
- `backend/tests/inteltest.py` runs against a fresh migrated Postgres database and a real
  HTTP server and exercises the HTTP, MCP and in-process adapters. The browser has
  dedicated logic/render/interaction tests, including mocked conflict recovery. The
  latest focused Postgres suite passed 199 checks; migration, web, MCP, sharing, merge,
  in-process agent, egress, Slack, Slack chat and logbook regression suites also passed.
  TypeScript, ESLint, frontend logic/interaction tests, production build and bundle
  checks passed. The automated frontend interaction suite uses mocked HTTP rather than a
  live server. A real HTTPX OTel smoke
  test traced an ordinary control request but excluded both intel and an operator-defined
  private URL; the full optional tracing stack was not exercised. The
  local scale experiment is reproducible with `ODDJOB_INTEL_BENCHMARK=1
  .venv/bin/python runtests.py inteltest` from `backend/`. On local Docker/Postgres 18,
  100,000 synthetic live files over 1,000 targets yielded warm module p95s of 14.60 ms
  for rare literal filenames-only, 16.40 ms for rare with context, and 12.57 ms for a
  common first page. Twelve timed calls per shape after warm-up; actual query plans
  showed the live body trigram index for the rare shapes and ordered live-path index for
  the common page. This is not deployment hardware, network end-to-end latency or a
  regex-at-scale benchmark. The prototype agent study is separate, not a production
  benchmark or a demonstration of general task accuracy.
- All three tables, their indexes and revisions are ordinary Postgres objects. The
  existing `deploy/pg17-to-18.sh` uses a whole-cluster `pg_dumpall`, so they are included
  without a separate file backup. A disposable Postgres 18 `pg_dumpall --clean --if-exists`
  and restore into a second fresh PG18 cluster verified the file body, two revisions,
  a typed link, and all Intel index names. This did not exercise the deployment's volume
  upgrade script against a live installation or a PG17 source.
  Keep backups under the engagement's retention and access policy. A purge removes the
  live row, revisions and link rows in the active database; it cannot retract external
  backups, PostgreSQL WAL/physical remnants, already delivered model context, or quoted
  conversation answers. Rotate any exposed credential and handle retained copies under
  the incident/retention policy. Secret detection is heuristic, not proof of absence.
