/**
 * What a person concluded about a finding.
 *
 * Separate from `status`, which is what has been DONE about it: a
 * confirmed issue can be open and a false positive can be closed,
 * and one field could not say both.
 *
 * Here rather than in a view because three places render it — the
 * table column, the row control and the modal — and three copies
 * of a vocabulary is how they stop agreeing.
 */
export type Triage = 'needs_investigating' | 'true_positive' | 'false_positive' | 'verified_benign'

export const TRIAGE: Array<{ value: Triage; label: string; color: string }> = [
  // `needs_investigating` first: it is the default, and the one a
  // scanner produces. The other three are somebody's judgement.
  { value: 'needs_investigating', label: 'Needs investigating', color: '#f5c518' },
  { value: 'true_positive', label: 'True positive', color: '#ff4d6d' },
  { value: 'verified_benign', label: 'Verified benign', color: '#4ade80' },
  { value: 'false_positive', label: 'False positive', color: '#7a8699' },
]

export const TRIAGE_LABEL: Record<string, string> =
  Object.fromEntries(TRIAGE.map((t) => [t.value, t.label]))

export const TRIAGE_COLOR: Record<string, string> =
  Object.fromEntries(TRIAGE.map((t) => [t.value, t.color]))

/** One verdict for a group of findings, or `mixed`.
 *
 *  A group control (a host's findings, a file's secrets, a collapsed
 *  `×2` row) has to say what the group currently IS before it offers to
 *  change it. Showing the first member's verdict would claim a whole
 *  file is a true positive because its first key was; `mixed` is the
 *  honest answer when the members disagree. An empty group has nothing
 *  to judge and reads as the default. */
export function verdictOf(triages: Array<string | null | undefined>): string {
  const seen = new Set(triages.map((t) => t || 'needs_investigating'))
  if (seen.size === 0) return 'needs_investigating'
  return seen.size === 1 ? [...seen][0] : 'mixed'
}

/** The ids a verdict would actually CHANGE, so a group button can say
 *  "mark 3" when 7 of 10 already carry it -- and do nothing, rather
 *  than write ten timeline entries, when all ten do. */
export function needsChange(
  rows: Array<{ id: number; triage?: string | null }>, verdict: string,
): number[] {
  return rows.filter((r) => (r.triage || 'needs_investigating') !== verdict)
    .map((r) => r.id)
}

/** The optimistic-store key for one finding's verdict (#552).
 *
 *  One key per FINDING, not per control: the row button, the group
 *  button above it, the All tab's select, the secrets table and both
 *  modals all show the same verdict, and keying it once is what makes a
 *  click in any of them move all of them -- and what lets a row clicked
 *  after its group out-rank the group's late answer. Finding ids are
 *  unique across engagements, so the project need not be in it. */
export const triageKey = (id: number) => `vuln:${id}:triage`

/** "mark 12 findings true positive", to follow "Could not". */
export function triageAction(n: number, verdict: string): string {
  const what = n === 1 ? 'this finding' : `${n.toLocaleString()} findings`
  if (verdict === 'needs_investigating') return `clear the verdict on ${what}`
  return `mark ${what} ${(TRIAGE_LABEL[verdict] ?? verdict).toLowerCase()}`
}

/** What the triage routes refuse an id for, in words. The server names
 *  WHICH ids and not why, and the reasons it has are these two
 *  (`_set_triage`): the finding is gone or invisible to this account,
 *  or the account cannot write to its engagement. */
export const TRIAGE_REFUSED_WHY =
  'refused: not found, or this account cannot write to that engagement'

export interface TriageCounts { fp: number; tp: number; untriaged: number }

/** A rollup row's FP / TP / untriaged counts as they read with the
 *  verdicts currently on screen.
 *
 *  The counts are the server's, from the last fetch. A verdict flipped
 *  in the expansion beneath shows at once, and the row above it has to
 *  agree -- a count and the thing it counts disagreeing on screen is
 *  the rule this view keeps relearning. So each member whose shown
 *  verdict differs from its server one moves one count from its old
 *  bucket to its new one. `verified_benign` is in none of the three,
 *  as on the server. The refetch then replaces the base and every
 *  override is dropped together, so the two never add up twice. */
export function shiftedCounts(
  base: TriageCounts,
  members: Array<{ id: number; triage?: string | null }>,
  shown: (id: number, server: string) => string,
): TriageCounts {
  const out = { ...base }
  const bucket = (t: string): keyof TriageCounts | null =>
    t === 'false_positive' ? 'fp' : t === 'true_positive' ? 'tp'
      : t === 'needs_investigating' ? 'untriaged' : null
  for (const m of members) {
    const server = m.triage || 'needs_investigating'
    const now = shown(m.id, server)
    if (now === server) continue
    const from = bucket(server), to = bucket(now)
    if (from) out[from] = Math.max(0, out[from] - 1)
    if (to) out[to] += 1
  }
  return out
}
