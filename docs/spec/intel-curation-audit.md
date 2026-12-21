# Intel curation audit

**Result:** Fresh subagents maintained a small, synthetic documentation collection well when given a durable correction, including in two routine handoffs that did not explicitly ask for an Intel edit. This is evidence about the documentation interface under test, not a production-default or long-term quality result.

## Method and results

The loopback test instance stored isolated archive-room fixtures in `INTELAUDIT`. Independent OpenCode subagents used a scoped HTTP wrapper exposing the real Intel list, read, search, and change operations. The task prompt told writers the tool surface and that the application guide existed. Cold readers got no facts from earlier runs. All schedule dates and policies were synthetic. Results were checked against recorded changes and live reads, not just the agents’ summaries.

| Task | Result | Content calls |
| --- | --- | ---: |
| Routine handoff, no request to write (2 fresh trials) | Both corrected the README and canonical schedule, removed an obsolete duplicate, preserved the unrelated cart instruction and uncertainty about Sunday | 8 each |
| Explicitly correct Intel (2 fresh trials) | Same outcomes; each committed in one atomic batch | 10 each |
| Add a genuinely new topic | Added one focused page, linked it from README, left intake unchanged, and said the named policy had not been independently inspected | 7 |
| Repeat the same correction in a fresh session | No write | 6 |
| Later correction in a fresh session | Updated the current routine schedule in both pages and retained the earlier time only as a one-off | 8 |
| Cold handoff reader | Recovered the updated time, remaining uncertainty, and which source superseded the older one | 4 |
| Cold discovery in the 1,000-target demo | Correct answer and source paths; one invalid root-path request; read all six ancillary pages to inventory the collection | 11 successful, 1 failed |

The change trials spent one request on the write and the rest on discovery and verification. The isolated change trials transferred roughly 5–9.5 kB each. The broader discovery task transferred about 39 kB. Calls and response bytes exclude authentication; these are neither end-to-end agent timings nor production throughput metrics.

## Quality boundaries

- [The application guide](../../backend/app/intel_guide.py) tells authors to prefer focused updates, remove duplicates, cite sources, and preserve uncertainty. That guidance is not a guarantee. The experiment did not run the production agent loop, vary models systematically, or follow months of mixed authorship. The five fixtures were small even though separate discovery was tried in a large project.
- [The store](../../backend/app/intel/store.py) has hard safeguards for exact versions and certain invalid bodies, paths, and references. It does not establish whether a claim is true, current, private prose, or redundant with another document. Most editorial checks are advisory. A move or removal can leave references in untouched documents stale.
- The strongest next test is a repeated, blinded documentation trial with unrelated updates, conflicting sources, and several editors. Compare whether a cold reader still answers correctly, how many stale copies remain, and how many unnecessary revisions accrue. Neither write volume nor file count is a quality metric by itself.
