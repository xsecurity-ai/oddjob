/**
 * True positive / False positive / clear, in place.
 *
 * Every tab of the Vulns view groups findings a different way, and the
 * verdict used to be settable only on the flat All tab or inside each
 * finding's window -- so triaging the forty hosts under one rollup row
 * was forty windows. This is the control those expansions put on each
 * row, and on the group above them.
 *
 * One component for every tab so the vocabulary, the colours and the
 * cache invalidation cannot drift between them: a verdict set in the
 * secrets panel has to move the rollup counts too, and three copies of
 * "which queries does a verdict touch" is how one of them stops doing so.
 */
import { Box, Chip, CircularProgress, Tooltip, alpha } from '@mui/material'
import { useQueryClient, type QueryClient } from '@tanstack/react-query'
import { api, type TriageResult, type VulnDetail } from '../lib/api'
import { severityKey } from '../lib/severity'
import {
  TRIAGE_COLOR, TRIAGE_LABEL, TRIAGE_REFUSED_WHY, needsChange, triageAction,
  triageKey, verdictOf,
} from '../lib/triage'
import { sayTrashed } from '../lib/trash'
import { useOptimistic } from '../lib/useOptimistic'
import { neon } from '../theme'

/** Every query a verdict shows up in. Invalidated, not reset: the
 *  cached page stays on screen while the new one loads, so an expanded
 *  row stays expanded and the grid keeps its scroll position -- the
 *  rollups' `placeholderData` and the detail lists' unchanged keys are
 *  what make that true.
 *
 *  Returns the refetch, so an optimistic verdict can hold its override
 *  until the lists behind it have caught up (#552). Dropping it sooner
 *  shows one frame of the OLD verdict between the click and the
 *  refetch, which is the flicker the optimistic store exists to remove. */
export async function invalidateTriage(qc: QueryClient): Promise<void> {
  // The rollups FIRST, then everything else. A rollup row's counts are
  // shown shifted by the verdicts in its open expansion
  // (`useOpenRowCounts`), and that shift is only right while the
  // members it is computed from are no newer than the counts. Fetching
  // both at once let the expansion land first for a moment, and the row
  // read its pre-click counts with nothing left to shift them.
  await Promise.all(['vulns-by-target', 'vulns-by-title']
    .map((key) => qc.invalidateQueries({ queryKey: [key] })))
  await Promise.all(['vulns', 'vulns-of-host', 'vulns-of-title', 'secrets',
                     'vuln', 'stats']
    .map((key) => qc.invalidateQueries({ queryKey: [key] })))
  // Counts elsewhere that leave out dismissed findings (#12). Not awaited:
  // no optimistic verdict is waiting on them.
  for (const key of ['trash', 'targets', 'target-detail', 'projects', 'project', 'explore']) {
    void qc.invalidateQueries({ queryKey: [key] })
  }
}

/** The bulk route refuses more than 5,000 ids. A big group is sent in
 *  slices, so every id it showed flipped was actually asked for. */
const BULK_MAX = 2000

async function sendTriage(ids: number[], verdict: string,
                          note?: string): Promise<TriageResult> {
  if (ids.length === 1) return api.setTriage(ids[0], verdict, note)
  const out: TriageResult & { trash_ids: number[] } = {
    changed: 0, noted: 0, refused: [], trash_ids: [] }
  const projects = new Set<string | null>()
  for (let i = 0; i < ids.length; i += BULK_MAX) {
    const r = await api.setTriageBulk(ids.slice(i, i + BULK_MAX), verdict)
    out.changed += r.changed
    out.refused.push(...(r.refused ?? []))
    if (r.trash_ids?.length) {
      out.trash_ids.push(...r.trash_ids)
      projects.add(r.trash_project ?? null)
    }
  }
  // One project's trash can be undone from; several have no one place.
  out.trash_project = projects.size === 1 ? [...projects][0] : null
  return out
}

/** Set a verdict on some findings, optimistically (#552).
 *
 *  The one path every triage control in the Vulns view takes -- the
 *  row and group buttons, the All tab's select and its bulk "Mark N",
 *  the finding window and the secret source window -- so they share one
 *  set of rules: the verdict moves on the click, the request follows,
 *  a refusal of the whole request puts every finding back with an
 *  alert, a PARTIAL refusal puts back only the refused ids with one
 *  alert naming how many and why, and the last click on a finding wins
 *  whichever control it came from (they share `triageKey`). */
export function useMarkTriage() {
  const qc = useQueryClient()
  const opt = useOptimistic()
  return (given: number[], verdict: string,
          o?: { note?: string; onSuccess?: (r: TriageResult) => void }) => {
    // A secrets group can name one finding through several of its
    // secrets; it is one finding, asked for and counted once.
    const ids = [...new Set(given)]
    return opt.runGroup<string, TriageResult>({
      keys: ids.map(triageKey),
      next: verdict,
      label: triageAction(ids.length, verdict),
      send: () => sendTriage(ids, verdict, o?.note),
      refused: (r) => ({ keys: (r.refused ?? []).map(triageKey),
                         reason: TRIAGE_REFUSED_WHY }),
      onSuccess: (r) => {
        const gone = r.trash_ids ?? []
        if (gone.length) {
          sayTrashed(gone.length === 1 ? 'False positive' : `${gone.length} false positives`,
                     r.trash_project ?? null, gone)
        }
        o?.onSuccess?.(r)
        return invalidateTriage(qc)
      },
    })
  }
}

type SeverityAnswer = Awaited<ReturnType<typeof api.setSeverity>>

/** Set one finding's severity, optimistically (#552).
 *
 *  Here beside the verdict because it is the other judgement the Vulns
 *  view lets a person make in place, and the All tab and the finding
 *  window both offer it: one path, one key (`severityKey`), so the two
 *  cannot disagree.
 *
 *  Reconciled to the severity the SERVER returns, not the one picked.
 *  The operator's value is the server's to keep (#528, `severity_source`
 *  becomes `operator`), and it is that answer -- value and owner -- that
 *  goes into the finding window's cache, so the control ends on what
 *  is stored even where the two could differ. */
export function useSetSeverity() {
  const qc = useQueryClient()
  const opt = useOptimistic()
  return (id: number, severity: string) => opt.run<string, SeverityAnswer>({
    key: severityKey(id),
    next: severity,
    label: `set the severity to ${severity}`,
    send: () => api.setSeverity(id, severity),
    reconcile: (r) => r.severity ?? severity,
    onSuccess: (r) => {
      qc.setQueryData<VulnDetail>(['vuln', id], (old) => old && {
        ...old,
        severity: r.severity ?? severity,
        severity_source: r.severity_source ?? old.severity_source,
      })
      // The lists, held until they land: a row's severity cell reads
      // the list, and dropping the override first would show the old
      // value for a frame. Severity also moves rollup counts.
      return Promise.all(['vulns', 'vulns-by-target', 'vulns-by-title',
                          'vulns-of-host', 'vulns-of-title', 'stats']
        .map((key) => qc.invalidateQueries({ queryKey: [key] })))
    },
  })
}

/** The three verdicts offered in place. `verified_benign` is left to
 *  the finding window: it is a claim that needs a reason, and a
 *  one-click button would make it the easiest verdict to give. An
 *  existing benign verdict is still SHOWN here, and can be cleared. */
const CHOICES = [
  { value: 'true_positive', short: 'TP', label: 'True positive' },
  { value: 'false_positive', short: 'FP', label: 'False positive' },
  { value: 'needs_investigating', short: 'Clear', label: 'Clear the verdict' },
] as const

export function TriageButtons({ rows, canWrite, group }: {
  /** The findings this control speaks for -- one on a row, every member
   *  on a group or a collapsed duplicate. */
  rows: Array<{ id: number; triage?: string | null }>
  canWrite: boolean
  /** A group control says how many it would change; a row's does not
   *  need to. */
  group?: boolean
}) {
  const opt = useOptimistic()
  const mark = useMarkTriage()
  // What each member shows: its in-flight verdict if a click is out on
  // it -- from this control or any other -- else what the server said.
  const shown = rows.map((r) => ({
    id: r.id, triage: opt.value(triageKey(r.id), r.triage || 'needs_investigating'),
  }))
  const pending = rows.some((r) => opt.pending(triageKey(r.id)))
  const current = verdictOf(shown.map((r) => r.triage))
  const color = current === 'mixed' ? neon.muted
    : (TRIAGE_COLOR[current] ?? neon.muted)
  const label = current === 'mixed' ? 'Mixed' : (TRIAGE_LABEL[current] ?? current)

  return (
    <Box onClick={(e) => e.stopPropagation()}
      sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.5,
            flex: '0 0 auto' }}>
      {/* The verdict as it stands, always -- a read-only account sees
          it too, it just gets no buttons. */}
      <Box component="span" title={current === 'mixed'
          ? 'These findings do not all carry the same verdict' : label}
        sx={{ fontSize: 10.5, color, minWidth: 64, whiteSpace: 'nowrap',
              overflow: 'hidden', textOverflow: 'ellipsis' }}>
        {label}
      </Box>
      {canWrite && CHOICES.map((c) => {
        const ids = needsChange(shown, c.value)
        const on = current === c.value
        const tint = c.value === 'needs_investigating'
          ? neon.muted : (TRIAGE_COLOR[c.value] ?? neon.muted)
        const tip = ids.length === 0
          ? (rows.length > 1 ? `All ${rows.length} are already ${TRIAGE_LABEL[c.value]?.toLowerCase()}`
                             : `Already ${TRIAGE_LABEL[c.value]?.toLowerCase()}`)
          : group || rows.length > 1
            ? `${c.label}: ${ids.length} of ${rows.length}`
            : c.label
        return (
          <Tooltip key={c.value} title={tip}>
            <span>
              <Chip size="small" clickable label={c.short}
                // Disabled only when there is nothing to change. Never
                // while a save is out: the next click is a new choice,
                // and the store makes it win.
                disabled={ids.length === 0}
                onClick={(e) => {
                  e.stopPropagation()
                  void mark(ids, c.value)
                }}
                aria-label={`${c.label}${rows.length > 1 ? ` (${ids.length})` : ''}`}
                aria-pressed={on}
                sx={{ height: 18, fontSize: 9.5, letterSpacing: '0.05em',
                      fontWeight: on ? 700 : 500,
                      bgcolor: on ? alpha(tint, 0.3) : alpha(tint, 0.08),
                      color: tint, border: `1px solid ${alpha(tint, on ? 0.8 : 0.4)}`,
                      '& .MuiChip-label': { px: 0.7 },
                      '&.Mui-disabled': { opacity: on ? 0.9 : 0.35 } }} />
            </span>
          </Tooltip>
        )
      })}
      {/* A hint that a save is out, nothing more. A refusal is an
          alert from the store, naming the count and the reason, and
          the refused findings are already back where they were. */}
      {pending && <CircularProgress size={10} data-triage-pending
        sx={{ color: neon.cyan }} />}
    </Box>
  )
}
