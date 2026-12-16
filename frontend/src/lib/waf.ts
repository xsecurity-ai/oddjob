/**
 * The vocabulary for WAF evidence.
 *
 * Two things live here rather than in a component, because more than one
 * surface names them and copies drift: the words the target's own
 * reachability uses, and the words a per-endpoint OBSERVATION uses.
 *
 * The distinction the whole feature rests on is kept here in words, not
 * only in a column: "not stated" is not "unknown", and a target may be
 * Unknown with no product recorded while three records say what each
 * endpoint actually did. Nothing in this file rolls one up into the other.
 */
import type { WafObservationWrite, WafSource } from './api'
import type { TargetReachability } from './api'

export const REACHABILITY: Record<TargetReachability, { label: string; meaning: string }> = {
  unknown: { label: 'Unknown', meaning: 'There is insufficient evidence about application reachability.' },
  reachable: { label: 'Reachable', meaning: 'All observed requests reached the application.' },
  partial: { label: 'Partial', meaning: 'Some observed requests reached the application; others were blocked at the edge.' },
  blocked: { label: 'Blocked', meaning: 'All observed requests were blocked at the edge.' },
}

export const REACHABILITY_OPTIONS = Object.entries(REACHABILITY).map(([value, { label }]) => ({ value, label }))

/** The outcome an OBSERVATION records, which is nullable: a record may
 *  say what was seen without claiming what happened at the edge. `null`
 *  is offered as its own choice and is not `unknown`. */
export const OUTCOME_OPTIONS: Array<{ value: '' | TargetReachability; label: string }> = [
  { value: '', label: 'Not stated' },
  ...REACHABILITY_OPTIONS.map(({ value, label }) => ({
    value: value as TargetReachability, label,
  })),
]

//: The states the INVENTORY marks, and the words it uses for them. Only a
//: state that says something about the edge is marked: "Blocked" and
//: "Partial" mean requests were refused at the filter, while "Reachable"
//: and "Unknown" are not a badge -- every unexamined target would carry
//: one, and a badge on every row marks nothing.
export const MARKED_REACHABILITY = ['blocked', 'partial'] as const
export type MarkedReachability = typeof MARKED_REACHABILITY[number]

/** The inventory's own words for a marked state: the verdict, and the
 *  context that makes it one.
 *
 *  Two strings rather than one, because the trailing note is a NOTE and
 *  not the cell's main text. "WAF: Blocked" at the end of a row of
 *  "UP"/"DOWN", a country and counts reads as an ALIVE or scan state;
 *  "WAF" alone belongs to the ROW and stays quiet, while the verdict keeps
 *  the weight it had when it was the only word there. The summary strip
 *  and the host window keep the unprefixed word, where the heading above
 *  them is already "WAF observation".
 *
 *  `length` is what the Host cell reserves, and it is the same string the
 *  marker draws (plus the space between the two parts), so a reserve and
 *  a label cannot disagree. */
export const WAF_MARKER_CONTEXT = 'WAF'

export function wafMarkerLabel(state: MarkedReachability): {
  context: string; verdict: string; text: string; length: number
} {
  const verdict = REACHABILITY[state].label
  const context = WAF_MARKER_CONTEXT
  const text = `${context}: ${verdict}`
  return { context, verdict, text, length: text.length }
}

export const SOURCE: Record<WafSource, { label: string; meaning: string }> = {
  saved_capture: {
    label: 'Saved exchange',
    meaning: 'This record cites a request and response already saved against this target.',
  },
  configuration: {
    label: 'Configuration',
    meaning: 'The product or rule was read off its own configuration.',
  },
  observation: {
    label: 'Observation',
    meaning: 'Somebody saw this happen; there is no saved exchange behind it.',
  },
}

export const SOURCE_OPTIONS = (Object.keys(SOURCE) as WafSource[])
  .map((value) => ({ value, ...SOURCE[value] }))

/** What the record's provenance means NOW, which is derived per read and
 *  never stored: an exchange can be pruned after the record was made.
 *
 *  Deliberately says "missing", not "deleted": the server withholds an
 *  exchange it cannot confirm as this engagement's in exactly the same
 *  shape (`capture: null`), and `capture_withheld` is what tells the two
 *  apart. Claiming a withheld capture was deleted would be a second,
 *  different false statement about somebody else's evidence. */
export const PROVENANCE: Record<'capture' | 'capture_deleted' | 'recorded', {
  label: string; meaning: string; missing: boolean
}> = {
  capture: {
    label: 'Saved exchange on file',
    meaning: 'The exchange this record cites is still saved.',
    missing: false,
  },
  capture_deleted: {
    label: 'Capture missing',
    meaning: 'The saved exchange this record cites cannot be checked here. '
      + 'What is left is the account of whoever wrote it.',
    missing: true,
  },
  recorded: {
    label: 'Recorded only',
    meaning: 'No saved exchange was cited. The record is what somebody wrote.',
    missing: false,
  },
}

/** An endpoint locator as it is shown. The value is stored trimmed; a
 *  `METHOD /path` is the form the server documents, so nothing is
 *  rewritten here. */
export function endpointLabel(endpoint: string): string {
  return endpoint.trim() || '(no endpoint recorded)'
}

/** "2 Aug 2026" in the reader's locale, or null when there is no date.
 *  An undated record stays visibly undated: the write time is a different
 *  fact and is shown separately. */
export function observedOn(iso: string | null | undefined): string | null {
  if (!iso) return null
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return null
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
}

/** A `datetime-local` value as the ISO instant the server wants, or null
 *  for "not stated". `new Date('2026-08-02T10:00')` is read as local
 *  time, which is what the operator typed; the server stores an instant. */
export function observedAtIso(local: string): string | null {
  const v = local.trim()
  if (!v) return null
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return null
  return d.toISOString()
}

/** An ISO instant as the value a `datetime-local` field round-trips
 *  (local wall time, no zone), or '' when there is none. */
export function observedAtLocal(iso: string | null | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
    + `T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export type WafDraft = {
  endpoint: string
  web_address_id: number | null
  product: string
  /** '' means not stated. */
  observed_result: '' | TargetReachability
  source: WafSource
  /** `datetime-local` wall time, '' when undated. */
  observed_at: string
  note: string
}

export const EMPTY_DRAFT: WafDraft = {
  endpoint: '', web_address_id: null, product: '', observed_result: '',
  source: 'observation', observed_at: '', note: '',
}

/** What is sent for this draft, or the sentence saying why it cannot be.
 *
 *  Kept out of the form so the rule is testable and so the CREATE path
 *  and the EDIT path cannot disagree about it: a record whose source is
 *  `saved_capture` must cite an exchange, both on the way in and after
 *  an edit (the server refuses either way; this refuses first and says
 *  why). Empty boxes become `null` — "not stated" — and never an empty
 *  string the server would have to interpret.
 */
export function draftProblem(d: WafDraft): string | null {
  if (!d.endpoint.trim()) return 'An endpoint is required: a path, or METHOD /path.'
  if (d.source === 'saved_capture' && d.web_address_id === null) {
    return 'A record from a saved exchange must cite one. Pick an exchange, or choose another source.'
  }
  if (d.observed_at.trim() && observedAtIso(d.observed_at) === null) {
    return 'That date and time could not be read. Clear it to leave the record undated.'
  }
  return null
}

export function draftBody(d: WafDraft): WafObservationWrite {
  return {
    endpoint: d.endpoint.trim(),
    web_address_id: d.web_address_id,
    product: d.product.trim() || null,
    observed_result: d.observed_result || null,
    source: d.source,
    observed_at: observedAtIso(d.observed_at),
    note: d.note.trim() || null,
  }
}
