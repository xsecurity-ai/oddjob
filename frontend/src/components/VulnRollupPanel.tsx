/**
 * The findings, rolled up two ways.
 *
 * "This host has 400 things wrong" and "this one thing is wrong on
 * 400 hosts" are different questions and neither answers the other.
 * The flat All tab answers a third — "what is wrong with this
 * estate" — and on a project with 23,000 findings it answers none of
 * them well.
 *
 * **Aggregated on the server.** Both tabs are a GROUP BY; the
 * findings behind a row are fetched only when it is expanded.
 * Grouping in the browser would mean shipping every finding first,
 * which is the thing this exists to avoid.
 *
 * **Real `DataTable`s.** They sort, filter, resize and export like
 * every other table here, and they expand — see `renderDetail`.
 * Expansion used to be impossible in the grid and the panels were
 * hand-rolled lists; that made them the only tables in the app that
 * looked different and did less.
 */
import { allPages } from '../lib/tableExport'
import { useEffect, useMemo, useState } from 'react'
import { Box, Chip, CircularProgress, Stack, Tooltip, alpha } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import type { ColumnDef } from '../lib/columns'
import { api, type Vuln, type VulnsByTargetRow, type VulnsByTitleRow } from '../lib/api'
import { SEVERITY_COLOR as SEV } from '../lib/severity'
import { TRIAGE, TRIAGE_COLOR, shiftedCounts, triageKey } from '../lib/triage'
import { useOptimistic } from '../lib/useOptimistic'
import { DataTable } from './DataTable'
import { TriageButtons } from './TriageButtons'
import { SECRET_VALIDATION_COLOR, SECRET_VALIDATION_LABEL } from '../lib/secretValidation'
import { ProofCell, ProveGroupDialog, type Group } from './ProveGroup'
import { useAuth } from '../lib/auth'
import { useServerTable } from '../lib/useServerTable'
import { neon, glow } from '../theme'

/** Worst first, and the order the server rolls up in. */
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const

/** A count cell. Zero is shown as a dash and not left blank: "no
 *  criticals" is an answer, and an empty cell reads as "not counted". */
function Count({ n, color }: { n: number; color?: string }) {
  if (!n) return <Box sx={{ color: alpha(neon.muted, 0.4) }}>—</Box>
  return (
    <Box sx={{ color: color ?? neon.text, fontWeight: 700,
               textShadow: color === neon.red ? glow(neon.red, 0.4) : 'none' }}>
      {n.toLocaleString()}
    </Box>
  )
}

function Severity({ value }: { value: string }) {
  return (
    <Box sx={{ fontSize: 10.5, fontWeight: 700, letterSpacing: '0.08em',
               textTransform: 'uppercase', color: SEV[value] ?? neon.muted,
               textShadow: value === 'critical' ? glow(neon.red, 0.45) : 'none' }}>
      {value}
    </Box>
  )
}

/** A compact triage breakdown: FP / TP / untriaged counts in one cell.
 *  Zero is shown as a dash so the column reads "nothing here" rather
 *  than blank. The tooltip spells out what each number means. */
function TriageBreakdown({ fp, tp, untriaged, showFp = true }: {
  fp: number; tp: number; untriaged: number
  /** By Target shows only what is still live: true positive and needs
   *  investigating (#12). Dismissed findings are not part of that tab. */
  showFp?: boolean
}) {
  if (!showFp) fp = 0
  if (!fp && !tp && !untriaged) {
    return <Box sx={{ color: alpha(neon.muted, 0.4) }}>—</Box>
  }
  const title = showFp
    ? `${fp} false positive · ${tp} true positive · ${untriaged} needs investigating`
    : `${tp} true positive · ${untriaged} needs investigating`
  return (
    <Tooltip title={title}>
      <Box sx={{ fontSize: 10.5, cursor: 'help', display: 'flex', gap: 0.5, alignItems: 'center' }}>
        {fp > 0 && (
          <Box component="span" sx={{ color: TRIAGE_COLOR['false_positive'], fontWeight: 700 }}>
            {fp}
          </Box>
        )}
        {tp > 0 && (
          <Box component="span" sx={{ color: TRIAGE_COLOR['true_positive'], fontWeight: 700 }}>
            {tp}
          </Box>
        )}
        {untriaged > 0 && (
          <Box component="span" sx={{ color: TRIAGE_COLOR['needs_investigating'], fontWeight: 700 }}>
            {untriaged}?
          </Box>
        )}
      </Box>
    </Tooltip>
  )
}

/** The open row's triage counts, moved by any verdict on screen that
 *  the server has not answered yet (#552).
 *
 *  Only the OPEN row can be moved: it is the only one whose members the
 *  browser holds, and its expansion is where the click was made. Every
 *  other row reads the server's counts as they are, and the refetch a
 *  verdict triggers brings them all up together. `placeholderData` on
 *  the rollup query keeps the page on screen through that refetch, so
 *  neither the expansion nor the scroll position moves. */
function useOpenRowCounts(members: Vuln[] | undefined,
                          countsAt: number, membersAt: number) {
  const opt = useOptimistic()
  // `opt.version` is what changes when a verdict does; the members and
  // the two fetch times are what change when the refetch lands.
  const v = opt.version
  return useMemo(() => {
    void v
    // Once the server has ANSWERED a verdict, a rollup fetched after
    // the members already counts it (the refetch is sent after the
    // answer, and rollups first -- see `invalidateTriage`). Shifting it
    // again would count it twice for the moment until the members land.
    // A verdict still in flight is in no count yet, so it always shifts.
    const countsNewer = countsAt > membersAt
    const shown = (id: number, server: string) => {
      const k = triageKey(id)
      if (countsNewer && !opt.pending(k)) return server
      return opt.value(k, server)
    }
    return (r: { triage_fp: number; triage_tp: number; triage_untriaged: number },
            isOpen: boolean) => {
      const base = { fp: r.triage_fp, tp: r.triage_tp, untriaged: r.triage_untriaged }
      if (!isOpen || !members) return base
      return shiftedCounts(base, members, shown)
    }
  // `opt` is a fresh object each render but reads one module-level
  // store; `v` is the dependency that actually moves.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [members, countsAt, membersAt, v])
}

/** The findings behind one expanded row. */
/** Worst first, then everything settled pushed to the bottom.
 *
 *  Three keys, in the order somebody reading an expanded host
 *  actually works:
 *
 *    severity   critical before info. Alphabetical would put
 *               `critical` before `high` by luck and `info` before
 *               `low` by accident, which is why this is a table and
 *               not a string compare.
 *    last scan  what the most recent scan said. `resolved` means the
 *               scan looked and it was gone, so it goes last -- it
 *               is the one row in the list nobody has to do anything
 *               about. `unconfirmed` does NOT go last: nothing that
 *               reports this finding has run since, so its absence
 *               is unmeasured rather than fixed.
 *    status     what somebody DID about it. Closed last, for the
 *               same reason: it is finished.
 *
 *  Then newest sighting, then title, so the order is stable between
 *  renders rather than whatever the server's `Vuln.id` happened to be.
 */
const SEV_RANK: Record<string, number> =
  Object.fromEntries(SEVERITIES.map((s, i) => [s, i]))

export function byWorstFirst(a: Vuln, b: Vuln): number {
  const sev = (SEV_RANK[a.severity] ?? 99) - (SEV_RANK[b.severity] ?? 99)
  if (sev) return sev
  const gone = Number(a.lifecycle === 'resolved') - Number(b.lifecycle === 'resolved')
  if (gone) return gone
  const shut = Number(a.status === 'closed') - Number(b.status === 'closed')
  if (shut) return shut
  const seen = (b.last_seen_at ?? '').localeCompare(a.last_seen_at ?? '')
  if (seen) return seen
  return (a.title ?? '').localeCompare(b.title ?? '')
}

/** `members` is every finding row the entry stands for, survivor
 *  included. A verdict set on a collapsed `×2` row is set on BOTH rows
 *  -- the count beside it counts them both, and marking only the
 *  survivor would leave the rollup's triage column disagreeing with
 *  the row that was just marked. */
export type Dup = Vuln & {
  dupes: number
  members: Array<{ id: number; triage: string }>
}

/** One entry per distinct thing, carrying how many rows said it.
 *
 *  A rollup's expansion is "what is this row made of", and listing
 *  the same host twice under one vulnerability answers a question
 *  nobody asked while contradicting the count beside it -- the `hosts`
 *  column already counts DISTINCT hosts, so two rows for one host made
 *  the table disagree with itself on screen.
 *
 *  Duplicates are real and routine: an importer that ran twice, or a
 *  source that recorded the same finding twice with different ids.
 *  Collapsing is a display decision and nothing is deleted.
 *
 *  **Port is part of the identity.** The same title on 443 and on
 *  8443 is two instances, not one row seen twice, and merging those
 *  would hide a genuine second exposure. Only rows that match on
 *  everything the view distinguishes are folded.
 *
 *  The survivor is the worst one, so collapsing can never lower what
 *  the row reports: an open critical and a closed duplicate of it
 *  collapse to the open critical.
 */
export function collapse(rows: Vuln[], sameAs: (v: Vuln) => string): Dup[] {
  const by = new Map<string, Dup>()
  for (const v of rows) {
    const k = sameAs(v)
    const had = by.get(k)
    const me = { id: v.id, triage: v.triage }
    if (!had) {
      by.set(k, { ...v, dupes: 1, members: [me] })
      continue
    }
    const keep = byWorstFirst(v, had) < 0 ? v : had
    by.set(k, { ...keep, dupes: had.dupes + 1, members: [...had.members, me] })
  }
  return [...by.values()]
}

function Detail({ rows, loading, onFinding, show, sameAs, canWrite }: {
  rows: Vuln[]
  loading: boolean
  onFinding: (id: number) => void
  /** Whether the verdict buttons are offered. The verdict itself is
   *  shown either way. */
  canWrite: boolean
  show: (v: Vuln) => React.ReactNode
  /** What makes two rows the same thing in THIS view. By Vuln is
   *  already filtered to one title, so a host is the identity; By
   *  Target is filtered to one host, so the title is. */
  sameAs: (v: Vuln) => string
}) {
  // Deduplicated and sorted here rather than at each call site: both
  // rollups expand into this, and two copies of either is two of
  // whatever they disagree about.
  const ordered = useMemo(
    () => collapse(rows, sameAs).sort(byWorstFirst), [rows, sameAs])
  if (loading) {
    return <Stack sx={{ alignItems: 'center', py: 1 }}>
      <CircularProgress size={15} sx={{ color: neon.cyan }} />
    </Stack>
  }
  if (!ordered.length) {
    return <Box sx={{ fontSize: 11.5, color: neon.muted }}>
      Nothing came back for this row.
    </Box>
  }
  return (
    <Stack spacing={0.2}>
      {/* The group, all at once. Over the ROWS the server returned, not
          the collapsed entries: a duplicate is still a finding with its
          own verdict, and the rollup's triage column counts it. */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1,
                 px: 0.6, pb: 0.4, mb: 0.2, fontSize: 10.5, color: neon.muted,
                 borderBottom: `1px solid ${alpha(neon.muted, 0.18)}` }}>
        <Box sx={{ flex: 1 }}>
          {`All ${rows.length.toLocaleString()} finding${rows.length === 1 ? '' : 's'} here`}
        </Box>
        <TriageButtons group canWrite={canWrite}
          rows={rows.map((v) => ({ id: v.id, triage: v.triage }))} />
      </Box>
      {ordered.map((v) => (
        <Box key={v.id} onClick={() => onFinding(v.id)}
          sx={{ display: 'flex', alignItems: 'center', gap: 1,
                px: 0.6, py: 0.4, fontSize: 11.5, borderRadius: 0.5,
                cursor: 'pointer',
                '&:hover': { backgroundColor: alpha(neon.cyan, 0.1) } }}>
          {show(v)}
          {!!v.port && (
            <Chip size="small" label={`:${v.port}`} variant="outlined"
              sx={{ height: 16, fontSize: 10, color: neon.muted,
                    borderColor: alpha(neon.muted, 0.35) }} />
          )}
          {/* Collapsed, not hidden. Several rows for one thing is a
              fact about the data -- usually an importer that ran
              twice, or a source that recorded it twice -- and an
              operator reconciling against that source needs to know
              the rows are there. */}
          {(v as Dup).dupes > 1 && (
            <Tooltip title={`${(v as Dup).dupes} finding rows say this. They
                             are the same thing here, so they are shown once;
                             open it to see the one this links to.`}>
              <Chip size="small" label={`×${(v as Dup).dupes}`}
                variant="outlined"
                sx={{ height: 16, fontSize: 10, color: neon.yellow,
                      borderColor: alpha(neon.yellow, 0.45) }} />
            </Tooltip>
          )}
          {/* Live or not, where the finding carries a credential (#444).
              Absent on everything else -- "no credential" is not
              "not validated". */}
          {!!v.secret_validation && (
            <Tooltip title="Whether the credential still works">
              <Chip size="small"
                label={SECRET_VALIDATION_LABEL[v.secret_validation] ?? v.secret_validation}
                sx={{ height: 16, fontSize: 10,
                      color: SECRET_VALIDATION_COLOR[v.secret_validation] ?? neon.muted,
                      bgcolor: alpha(SECRET_VALIDATION_COLOR[v.secret_validation] ?? neon.muted, 0.12),
                      border: `1px solid ${alpha(SECRET_VALIDATION_COLOR[v.secret_validation] ?? neon.muted, 0.45)}` }} />
            </Tooltip>
          )}
          <TriageButtons canWrite={canWrite} rows={(v as Dup).members} />
        </Box>
      ))}
    </Stack>
  )
}

// ---------------------------------------------------------- by target
export function VulnsByTarget({ project, onFinding, expand, onExpand }: {
  project: string | null
  onFinding: (id: number) => void
  /** The row the URL says is expanded, or null. */
  expand?: string | null
  /** Tell the URL which row is open. */
  onExpand?: (id: string | null) => void
}) {
  const { canWrite } = useAuth()
  // Controlled by the URL when the view passes it down: a pasted link
  // naming a host expands that host, and collapsing one drops `?expand=`.
  const open = expand ?? null
  const setOpen = onExpand ?? (() => {})
  // What a click on the proof column is asking for, held until the
  // dialog confirms it. The row, not just the host: the dialog names
  // the finding count and that lives on the row.
  const [prove, setProve] = useState<
    { group: Group; total: number } | null>(null)
  // Paged in the database, like the findings list. This fetched the
  // whole rollup -- 1,603 hosts here, and the by-vuln one is 10,860
  // rows and 2.0 MB -- and let the browser sort it, which made the
  // ordering a statement about the rows it happened to hold.
  const table = useServerTable('vulns-by-target', {
    sort: 'total', order: 'desc', pageSize: 100,
    filterable: ['host', 'severity', 'triage'],
    url: true,
  })
  const q = useQuery({
    queryKey: ['vulns-by-target', project, table.query],
    queryFn: () => api.vulnsByTarget(project as string, {
      sort: table.query.sort, order: table.query.order,
      limit: table.query.pageSize,
      offset: table.query.page * table.query.pageSize,
      q: table.query.q || undefined,
      filters: table.query.filters || undefined, logic: table.query.logic,
    }),
    enabled: !!project,
    placeholderData: (prev) => prev,
  })
  const { setTotal, setPage } = table
  useEffect(() => { setTotal(q.data?.total ?? 0) }, [setTotal, q.data?.total])
  useEffect(() => { setPage(0) }, [setPage, project])
  const detail = useQuery({
    queryKey: ['vulns-of-host', project, open],
    queryFn: () => api.vulnsForHost(project as string, open as string),
    enabled: !!open && !!project,
  })
  const countsOf = useOpenRowCounts(detail.data?.items,
    q.dataUpdatedAt, detail.dataUpdatedAt)

  // Memoised: a fresh array every render makes every memo in
  // TableGrid keyed on `columns` recompute, and TanStack rebuild
  // its column model from them.
  const columns: ColumnDef<VulnsByTargetRow>[] = useMemo(() => [
    { field: 'host', headerName: 'Host', flex: 2, minWidth: 220,
      renderCell: (p) => (
        <Box sx={{ fontFamily: `'Share Tech Mono', monospace`,
                   color: neon.cyan }}>{p.value}</Box>
      ) },
    { field: 'total', headerName: 'Vulns', width: 92, type: 'number',
      renderCell: (p) => <Count n={p.value as number} /> },
    ...SEVERITIES.map((s): ColumnDef<VulnsByTargetRow> => ({
      field: s,
      headerName: s === 'critical' ? 'Crit' : s[0].toUpperCase() + s.slice(1),
      width: s === 'critical' ? 80 : 76,
      type: 'number',
      renderCell: (p) => <Count n={p.value as number} color={SEV[s]} />,
    })),
    {
      // Triage breakdown: true positive and needs investigating only (#12).
      field: 'triage_tp', headerName: 'Triage', width: 120, type: 'number',
      renderCell: (p) => {
        const r = p.row as VulnsByTargetRow
        const c = countsOf(r, r.host === open)
        return <TriageBreakdown fp={c.fp} tp={c.tp} untriaged={c.untriaged} showFp={false} />
      },
    },
    { field: 'triage', headerName: 'Filter triage', width: 0,
      type: 'singleSelect', valueOptions: TRIAGE.map((t) => t.value),
      renderCell: () => null },
    {
      // Sorted by how much of the host is PROVED, not by the raw
      // count: "40 of 40" and "40 of 4,000" are the same number and
      // opposite answers to "is this host evidenced".
      field: 'proofs', headerName: 'Proof', width: 148, type: 'number',
      // Ranked by COVERAGE in SQL -- see BY_TARGET_SORT. "40 of 40"
      // and "40 of 4,000" are the same number and opposite answers,
      // and a browser-side comparator would only order the page.
      renderCell: (p) => {
        const r = p.row as VulnsByTargetRow
        return <ProofCell proofs={r.proofs} requested={r.requested}
          total={r.total}
          onProve={canWrite(project) ? () => setProve({
            group: { host: r.host, q: table.query.q || undefined,
            filters: table.query.filters || undefined, logic: table.query.logic },
            total: r.total }) : undefined} />
      },
    },
  ], [canWrite, project, countsOf, open, table.query.q, table.query.filters,
      table.query.logic])

  return (
    <>
    <DataTable
      rows={q.data?.items ?? []}
      columns={columns as ColumnDef[]}
      loading={q.isLoading}
      error={q.error as Error | null}
      tableId="vulns-by-target"
      server={table}
      exportAll={() => allPages((limit, offset) => api.vulnsByTarget(project as string, {
        sort: table.query.sort, order: table.query.order, limit, offset,
        q: table.query.q || undefined,
        filters: table.query.filters || undefined, logic: table.query.logic,
      }))}
      // The host IS the identity here; the rollup has one row each.
      getRowId={(r) => (r as VulnsByTargetRow).host}
      initialSort={{ field: 'total', sort: 'desc' }}
      expanded={open}
      onExpand={setOpen}
      renderDetail={() => (
        <Detail rows={detail.data?.items ?? []} loading={detail.isLoading}
          onFinding={onFinding} canWrite={canWrite(project)}
          // One host's findings, so two rows are the same thing when
          // the title, severity and port match.
          sameAs={(v) => `${v.title}\u0000${v.severity}\u0000${v.port ?? ''}`
                         + `\u0000${v.protocol ?? ''}`}
          show={(v) => (
            <>
              <Box sx={{ width: 62, flex: '0 0 auto' }}>
                <Severity value={v.severity} />
              </Box>
              <Box sx={{ flex: 1, minWidth: 0, color: neon.text,
                         overflow: 'hidden', textOverflow: 'ellipsis',
                         whiteSpace: 'nowrap' }}>{v.title}</Box>
            </>
          )} />
      )}
      note={'One row per host, worst first. Expand a host to see what '
            + 'was found on it; the findings are fetched only when you do. '
            + 'Proof shows how much of the host is evidenced — press it '
            + 'to have one written for everything here that has none.'
            // NOT `truncated`: that means "more rows than the limit",
            // which is true of every page by definition now. Paging
            // replaced the condition it warned about — there is no
            // longer a cut-short list, only a page of a known total.
            + (q.data?.total
               ? ` ${q.data.total.toLocaleString()} hosts in all.` : '')}
    />
    {project && (
      <ProveGroupDialog project={project} total={prove?.total}
        group={prove && prove.group} onClose={() => setProve(null)} />
    )}
    </>
  )
}

// ------------------------------------------------------------ by vuln
export function VulnsByTitle({ project, onFinding, expand, onExpand }: {
  project: string | null
  onFinding: (id: number) => void
  /** The row the URL says is expanded, or null. */
  expand?: string | null
  /** Tell the URL which row is open. */
  onExpand?: (id: string | null) => void
}) {
  const { canWrite } = useAuth()
  // Controlled by the URL when the view passes it down: a pasted link
  // naming a title expands that row, and collapsing one drops `?expand=`.
  const open = expand ?? null
  const setOpen = onExpand ?? (() => {})
  const [prove, setProve] = useState<
    { group: Group; total: number } | null>(null)
  // The bigger of the two: 10,860 rows and 2.0 MB fetched to show a
  // screenful. Paged and ordered in the database now.
  const table = useServerTable('vulns-by-title', {
    sort: 'hosts', order: 'desc', pageSize: 100,
    filterable: ['title', 'severity', 'triage'],
    url: true,
  })
  const q = useQuery({
    queryKey: ['vulns-by-title', project, table.query],
    queryFn: () => api.vulnsByTitle(project as string, {
      sort: table.query.sort, order: table.query.order,
      limit: table.query.pageSize,
      offset: table.query.page * table.query.pageSize,
      q: table.query.q || undefined,
      filters: table.query.filters || undefined, logic: table.query.logic,
    }),
    enabled: !!project,
    placeholderData: (prev) => prev,
  })
  const { setTotal, setPage } = table
  useEffect(() => { setTotal(q.data?.total ?? 0) }, [setTotal, q.data?.total])
  useEffect(() => { setPage(0) }, [setPage, project])
  // The row id carries BOTH halves of the key, because the rollup is
  // unique on (title, severity) and the same title at two severities
  // is two rows with two different host lists.
  const [title, severity] = (open ?? '\u0000').split('\u0000')
  const detail = useQuery({
    queryKey: ['vulns-of-title', project, title, severity],
    queryFn: () => api.vulnsForTitle(project as string, title, severity),
    enabled: !!open && !!project,
  })
  const countsOf = useOpenRowCounts(detail.data?.items,
    q.dataUpdatedAt, detail.dataUpdatedAt)

  const columns: ColumnDef<VulnsByTitleRow>[] = [
    { field: 'severity', headerName: 'Severity', width: 104,
      type: 'singleSelect', valueOptions: [...SEVERITIES],
      renderCell: (p) => <Severity value={String(p.value)} /> },
    { field: 'title', headerName: 'Finding', flex: 3, minWidth: 260 },
    { field: 'hosts', headerName: 'Hosts', width: 96, type: 'number',
      renderCell: (p) => (
        <Tooltip title="Distinct hosts carrying this finding at this severity">
          <Box sx={{ color: neon.cyan, fontWeight: 700, cursor: 'help' }}>
            {(p.value as number).toLocaleString()}
          </Box>
        </Tooltip>
      ) },
    { field: 'total', headerName: 'Findings', width: 100, type: 'number',
      renderCell: (p) => <Count n={p.value as number} /> },
    {
      // Triage breakdown: FP / TP / untriaged at a glance.
      field: 'triage_fp', headerName: 'Triage', width: 120, type: 'number',
      renderCell: (p) => {
        const r = p.row as VulnsByTitleRow
        const c = countsOf(r, `${r.title}\u0000${r.severity}` === open)
        return <TriageBreakdown fp={c.fp} tp={c.tp} untriaged={c.untriaged} />
      },
    },
    { field: 'triage', headerName: 'Filter triage', width: 0,
      type: 'singleSelect', valueOptions: TRIAGE.map((t) => t.value),
      renderCell: () => null },
    {
      field: 'proofs', headerName: 'Proof', width: 148, type: 'number',
      // Ranked by coverage in SQL — see BY_TITLE_SORT.
      renderCell: (p) => {
        const r = p.row as VulnsByTitleRow
        return <ProofCell proofs={r.proofs} requested={r.requested}
          total={r.total}
          // The title AND its severity. The rollup groups on the
          // pair, so proving "this row" without the severity would
          // reach the other row that shares the title.
          onProve={canWrite(project) ? () => setProve({
            group: { title: r.title, severity: r.severity, q: table.query.q || undefined,
            filters: table.query.filters || undefined, logic: table.query.logic },
            total: r.total }) : undefined} />
      },
    },
  ]

  return (
    <>
    <DataTable
      rows={q.data?.items ?? []}
      columns={columns as ColumnDef[]}
      loading={q.isLoading}
      error={q.error as Error | null}
      tableId="vulns-by-title"
      server={table}
      exportAll={() => allPages((limit, offset) => api.vulnsByTitle(project as string, {
        sort: table.query.sort, order: table.query.order, limit, offset,
        q: table.query.q || undefined,
        filters: table.query.filters || undefined, logic: table.query.logic,
      }))}
      getRowId={(r) => {
        const v = r as VulnsByTitleRow
        // NUL as the separator: a finding title can contain anything
        // a scanner put in it, including the punctuation an obvious
        // separator would use.
        return `${v.title}\u0000${v.severity}`
      }}
      initialSort={{ field: 'hosts', sort: 'desc' }}
      expanded={open}
      onExpand={setOpen}
      renderDetail={() => (
        <Detail rows={detail.data?.items ?? []} loading={detail.isLoading}
          onFinding={onFinding} canWrite={canWrite(project)}
          // Already filtered to one title and severity, so the HOST
          // is the identity — which is also what the `hosts` column
          // counts, and the two must agree.
          sameAs={(v) => `${v.host}\u0000${v.port ?? ''}\u0000${v.protocol ?? ''}`}
          show={(v) => (
            <Box sx={{ flex: 1, minWidth: 0,
                       fontFamily: `'Share Tech Mono', monospace`,
                       color: neon.cyan, overflow: 'hidden',
                       textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {v.host}
            </Box>
          )} />
      )}
      note={'One row per finding AT a severity — two scanners that '
            + 'disagree about the same thing are two rows, each with its '
            + 'own host count. Expand one to see which hosts carry it.'
            + (q.data?.total
               ? ` ${q.data.total.toLocaleString()} in all.` : '')}
    />
    {project && (
      <ProveGroupDialog project={project} total={prove?.total}
        group={prove && prove.group} onClose={() => setProve(null)} />
    )}
    </>
  )
}
