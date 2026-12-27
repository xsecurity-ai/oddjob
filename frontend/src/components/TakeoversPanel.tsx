import { allPages } from '../lib/tableExport'
import { useMemo } from 'react'
import { Box, Button, MenuItem, Select, Stack, Tooltip, alpha } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ColumnDef } from '../lib/columns'
import { api, type Takeover } from '../lib/api'
import { DataTable } from './DataTable'
import { TRIAGE, TRIAGE_COLOR } from '../lib/triage'
import { neon, glow, themed } from '../theme'

/** How sure we are, and what each word actually claims.
 *
 *  Deliberately not a severity scale, and the four do not point the
 *  same way. `dangling` and `fingerprint` are two kinds of evidence
 *  that a name is unclaimed. `live` is evidence it is claimed and
 *  serving — a finished answer, in the other direction. `candidate`
 *  is the absence of all three; coloring it like a finding is
 *  exactly how a tester spends a morning proving a live Shopify
 *  store belongs to the client. */
/** How hard the claim is, and what that means for the finding.
 *
 *  Severity is DERIVED from this on the server -- easy maps to
 *  critical, impossible to low -- so the two are never shown
 *  disagreeing. The color follows the severity rather than the
 *  difficulty word, because an operator scanning the column is
 *  looking for what to do first, not for an adjective.
 */
const DIFFICULTY: Record<string, {
  label: string; color: string; sev: string; why: string
}> = themed(() => ({
  easy: {
    label: 'EASY', color: neon.red, sev: 'critical',
    why: 'Anyone can claim this name: free, instant, and the claimant '
       + 'chooses it. Evidenced, so this is a takeover you can demonstrate.',
  },
  medium: {
    // palettes.ts documents orange as the high-severity color,
    // which is exactly what medium maps to.
    label: 'MEDIUM', color: neon.orange, sev: 'high',
    why: 'Claimable, but it needs an account and usually a paid plan or '
       + 'an email verification first.',
  },
  hard: {
    label: 'HARD', color: neon.yellow, sev: 'medium',
    why: 'A real barrier: enterprise onboarding, domain validation the '
       + 'client controls, or a race you have to win. Also what an '
       + 'UNCHECKED row is capped at, however easy its provider -- '
       + 'establishing the name is free is itself the first step.',
  },
  impossible: {
    label: 'IMPOSSIBLE', color: neon.muted, sev: 'low',
    why: 'The name cannot be re-registered by anyone -- the provider '
       + 'assigned it. The dangling record is still worth removing, but '
       + 'it is DNS hygiene and not an exploitable takeover. Reporting '
       + 'it as the latter overstates the finding.',
  },
}))

const VERDICT: Record<string, { label: string; color: string; why: string }> = themed(() => ({
  dangling: {
    label: 'Dangling', color: neon.pink,
    why: 'The chain reached a name that does not resolve. The record points at nothing.',
  },
  fingerprint: {
    label: 'Fingerprint', color: '#ff9f43',
    why: "The provider served its own “nothing is here” page.",
  },
  live: {
    label: 'Live', color: alpha(neon.muted, 0.55),
    why: 'The provider served something only a resource that exists can serve '
       + '— a WAF page, a 405, a geo block. The name is claimed. Not a '
       + 'takeover, and no finding is raised for it.',
  },
  candidate: {
    label: 'Candidate', color: neon.muted,
    why: 'Points at a provider that hands out subdomains, and no check could '
       + 'be run. This is not a finding yet — it is a thing to go and look at.',
  },
}))

/** Names in this engagement pointing at a service that hands out
 *  subdomains to whoever asks first.
 *
 *  Read-only with respect to the network: every row here was decided
 *  from CNAMEs the agent already collected and responses already
 *  captured. Refresh re-derives from what is on record and resolves
 *  nothing itself, which is why it is safe to press during an
 *  engagement without putting traffic anywhere.
 */
export function TakeoversPanel({ project }: { project: string | null }) {
  const qc = useQueryClient()

  const { data, isLoading, error } = useQuery({
    queryKey: ['takeovers', project],
    queryFn: () => api.takeovers({ project: project ?? undefined }),
    enabled: true,
  })

  const refresh = useMutation({
    mutationFn: () => api.refreshTakeovers(project ?? ''),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['takeovers', project] }) },
  })

  const triage = useMutation({
    mutationFn: ({ id, state }: { id: number; state: string }) =>
      api.updateTakeover(id, project ?? '', { state }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['takeovers', project] }) },
  })

  const rows = data?.items ?? []
  const counts = rows.reduce<Record<string, number>>((a, r) => {
    a[r.verdict] = (a[r.verdict] ?? 0) + 1
    return a
  }, {})

  // Destructured, not depended on whole: React Query rebuilds
  // the result object every render, so a memo that depends on it
  // is rebuilt every render too and buys nothing.
  const { mutate: setState } = triage

  // Memoised: a fresh array every render makes every memo in
  // TableGrid keyed on `columns` recompute, and TanStack rebuild
  // its column model from them.
  const columns: ColumnDef<Takeover>[] = useMemo(() => [
    {
      field: 'hostname', headerName: 'Hostname', flex: 2, minWidth: 220,
      renderCell: (p) => (
        <Box sx={{ color: neon.pink, fontWeight: 600, fontSize: 11.5,
                   overflow: 'hidden', textOverflow: 'ellipsis' }}>
          {String(p.value ?? '')}
        </Box>
      ),
    },
    {
      field: 'cname', headerName: 'Points at', flex: 2, minWidth: 240,
      renderCell: (p) => {
        const row = p.row as Takeover
        // The hop that matched on top, the rest of the chain under
        // it. An intermediate hop is frequently the interesting one
        // and showing only the last would hide it.
        const rest = row.cname_chain.filter((c) => c !== row.cname)
        return (
          <Stack spacing={0} sx={{ py: 0.5, minWidth: 0 }}>
            <Box sx={{ fontFamily: 'ui-monospace, Menlo, monospace',
                       fontSize: 11.5, color: neon.cyan,
                       overflow: 'hidden', textOverflow: 'ellipsis' }}>
              {row.cname}
            </Box>
            {rest.length > 0 && (
              <Box sx={{ fontSize: 10.5, color: alpha(neon.muted, 0.8),
                         overflow: 'hidden', textOverflow: 'ellipsis' }}>
                via {rest.join(' → ')}
              </Box>
            )}
          </Stack>
        )
      },
    },
    {
      field: 'provider', headerName: 'Provider', width: 170,
      renderCell: (p) => {
        const row = p.row as Takeover
        return (
          <Stack spacing={0} sx={{ py: 0.5, minWidth: 0 }}>
            <Box sx={{ fontSize: 11.5, color: neon.text }}>{String(p.value ?? '')}</Box>
            {/* The distinction that stops a report overstating itself:
                a beanstalk or CloudFront record dangles but is not
                freely re-registerable. */}
            {!row.claimable && (
              <Tooltip title="This record dangles, but the name is not freely
                              re-registerable — treat it as hygiene, not an
                              exploitable takeover.">
                <Box sx={{ fontSize: 10, color: alpha(neon.muted, 0.9),
                           letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                  not claimable
                </Box>
              </Tooltip>
            )}
          </Stack>
        )
      },
    },
    {
      field: 'verdict', headerName: 'Verdict', width: 130,
      renderCell: (p) => {
        const v = VERDICT[String(p.value)] ?? VERDICT.candidate
        return (
          <Tooltip title={v.why} enterDelay={300}>
            <Box sx={{ color: v.color, fontSize: 10.5, letterSpacing: '0.08em',
                       textTransform: 'uppercase', cursor: 'help' }}>
              {v.label}
            </Box>
          </Tooltip>
        )
      },
    },
    {
      // Beside the verdict on purpose: "is it dangling" and "could you
      // actually take it" are the two halves of the same judgement,
      // and a reader who sees one without the other draws the wrong
      // conclusion in both directions.
      field: 'difficulty', headerName: 'Difficulty', width: 128,
      renderCell: (p) => {
        const row = p.row as Takeover
        const d = DIFFICULTY[String(p.value)] ?? DIFFICULTY.hard
        return (
          <Tooltip
            enterDelay={300}
            title={
              <Box>
                <Box sx={{ fontWeight: 700, mb: 0.5 }}>
                  {d.label} — reported as {row.severity || d.sev}
                </Box>
                <Box sx={{ mb: 0.75 }}>{d.why}</Box>
                {/* The steps, in the tooltip as well as the drawer:
                    the question "what would it take" is asked while
                    reading the row, not after opening it. */}
                {row.steps?.length > 0 && (
                  <Box component="ol" sx={{ pl: 2, m: 0 }}>
                    {row.steps.map((st, i) => (
                      <Box component="li" key={i} sx={{ mb: 0.25 }}>{st}</Box>
                    ))}
                  </Box>
                )}
              </Box>
            }>
            <Box sx={{ color: d.color, fontSize: 10.5,
                       letterSpacing: '0.08em', cursor: 'help',
                       fontWeight: d.label === 'EASY' ? 700 : 400,
                       textShadow: d.label === 'EASY'
                         ? glow(neon.red, 0.5) : 'none' }}>
              {d.label}
            </Box>
          </Tooltip>
        )
      },
    },
    {
      field: 'evidence', headerName: 'Evidence', flex: 2, minWidth: 220,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => {
        const row = p.row as Takeover
        if (!row.evidence) {
          // Only rows written before the detector explained itself.
          // A bare "not determined" tells a reader a conclusion is
          // absent without telling them WHAT is absent, which is the
          // one thing they need in order to go and settle it — so
          // this is a fallback, not the normal path.
          return (
            <Tooltip title="This row predates the detector recording why
                            neither check could be run. Refresh to get the
                            reason.">
              <Box sx={{ fontSize: 11, color: alpha(neon.muted, 0.6),
                         fontStyle: 'italic', cursor: 'help' }}>
                not determined — refresh for why
              </Box>
            </Tooltip>
          )
        }
        if (row.verdict === 'candidate' || row.verdict === 'live') {
          // Prose, not a marker: this says what is MISSING and what
          // to run to settle it, so it is read rather than matched.
          // Monospace and nowrap would make a sentence unreadable.
          return (
            <Tooltip title={row.evidence}>
              <Box sx={{ fontSize: 11, color: alpha(neon.muted, 0.95),
                         cursor: 'help', overflow: 'hidden',
                         textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {row.evidence}
              </Box>
            </Tooltip>
          )
        }
        return (
          <Box sx={{ fontFamily: 'ui-monospace, Menlo, monospace', fontSize: 11,
                     color: alpha(neon.text, 0.85), overflow: 'hidden',
                     textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {row.evidence}
          </Box>
        )
      },
    },
    {
      field: 'state', headerName: 'Triage', width: 190,
      // A picker of the labels shown, holding the stored values: typing
      // "False positive" into a text filter never matched `false_positive`.
      type: 'singleSelect',
      valueOptions: TRIAGE.map((t) => ({ value: t.value, label: t.label })),
      renderCell: (p) => {
        const row = p.row as Takeover
        return (
          <Select
            size="small" variant="standard" disableUnderline
            value={row.state}
            onClick={(e) => e.stopPropagation()}
            onChange={(e) => setState({ id: row.id, state: e.target.value })}
            sx={{
              fontSize: 11, color: TRIAGE_COLOR[row.state] ?? neon.muted,
              '& .MuiSelect-select': { py: 0.25 },
            }}>
            {TRIAGE.map((t) => (
              <MenuItem key={t.value} value={t.value}
                sx={{ fontSize: 11.5, color: t.color }}>
                {t.label}
              </MenuItem>
            ))}
          </Select>
        )
      },
    },
  ], [setState])

  return (
    <Stack sx={{ height: '100%', minHeight: 0 }}>
      <Stack direction="row" spacing={1.5}
        sx={{ alignItems: 'center', px: 2, py: 1 }}>
        {/* The counts, strongest first, so the shape of the list is
            readable before anything is clicked. */}
        {/* All four, `live` included. It is the verdict most rows
            land on once the detector can tell a serving resource
            from an unclaimed one, and leaving it out of the summary
            meant a table of thirty rows whose counts added up to
            eighteen — which reads as a bug in the table rather than
            as the answer it is. */}
        {(['dangling', 'fingerprint', 'candidate', 'live'] as const).map((v) => (
          <Tooltip key={v} title={VERDICT[v].why} enterDelay={300}>
            <Box sx={{ fontSize: 11, letterSpacing: '0.07em',
                       textTransform: 'uppercase', cursor: 'help',
                       color: counts[v] ? VERDICT[v].color : alpha(neon.muted, 0.5) }}>
              {counts[v] ?? 0} {VERDICT[v].label}
            </Box>
          </Tooltip>
        ))}
        <Box sx={{ flex: 1 }} />
        <Tooltip title="Re-derive from the CNAMEs already on record. Sends no
                        traffic to the client — nothing is resolved or fetched.">
          <span>
            <Button
              size="small" variant="outlined"
              disabled={!project || refresh.isPending}
              onClick={() => refresh.mutate()}
              sx={{ fontSize: 10.5, letterSpacing: '0.1em',
                    color: neon.cyan, borderColor: alpha(neon.cyan, 0.4),
                    '&:hover': { borderColor: neon.cyan,
                                 textShadow: glow(neon.cyan, 0.5) } }}>
              {refresh.isPending ? 'Re-deriving…' : 'Refresh'}
            </Button>
          </span>
        </Tooltip>
      </Stack>
      {/* A flex COLUMN, not a plain block. `DataTable` is built to be
          a flex child -- `flex: 1; min-height: 0; overflow: hidden` --
          and in a block parent none of that does anything: `flex` is
          ignored, the table grows past the box, and `overflow:
          hidden` on an ancestor clips the rest of the rows away with
          no scrollbar to reach them. */}
      <Box sx={{ flex: 1, minHeight: 0, display: 'flex',
                 flexDirection: 'column' }}>
        <DataTable
          exportAll={() => allPages((limit, offset) => api.takeovers({
            project: project ?? undefined, limit, offset }))}
          rows={rows}
          columns={columns as ColumnDef[]}
          loading={isLoading}
          error={(error ?? refresh.error ?? triage.error) as Error | null}
          getRowId={(r) => (r as Takeover).id}
          // No `kind`: these rows are re-derived from DNS on every
          // refresh, so adding or deleting one here would be undone
          // by the next pass. Triage is the only thing that persists,
          // and it has its own column.
          tableId="takeovers"
          project={project}
          canWrite={false}
          note={!project
            ? 'Pick an engagement to see its takeover candidates'
            : `${rows.length} name(s) pointing at a provider that hands out subdomains`}
        />
      </Box>
    </Stack>
  )
}
