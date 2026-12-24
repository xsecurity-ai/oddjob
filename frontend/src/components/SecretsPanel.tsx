import { allPages } from '../lib/tableExport'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Box, Stack, Tooltip, alpha, Chip } from '@mui/material'
import { RestartAlt as RestartAltIcon } from '@mui/icons-material'
import { useQuery } from '@tanstack/react-query'
import type { ColumnDef } from '../lib/columns'
import { api, type SecretRow } from '../lib/api'
import { DataTable } from './DataTable'
import { SecretSourceModal } from './SecretSourceModal'
import { ProofCell, ProveGroupDialog, type Group } from './ProveGroup'
import { useAuth } from '../lib/auth'
import { parse, replace, useRouteId, useRouteParam } from '../lib/route'
import { TriageButtons } from './TriageButtons'
import { TRIAGE } from '../lib/triage'
import { SEVERITY_COLOR as SEV_COLOR } from '../lib/severity'
import { SECRET_VALIDATION, SECRET_VALIDATION_COLOR,
         SECRET_VALIDATION_LABEL } from '../lib/secretValidation'
import { neon, glow } from '../theme'

/** The value, in clear, in a monospace cell. Click it for the source.
 *
 *  Never shortened. An ellipsis through the middle of a credential
 *  is the one place it is actively harmful: half a key is not a
 *  key, and somebody deciding whether two rows are the same secret
 *  needs the characters that differ, which are as likely to be at
 *  the end as the start.
 *
 *  So the whole value is in the DOM and the cell scrolls sideways
 *  rather than wrapping.
 *
 *  `user-select: all` is deliberately NOT set any more. It made one
 *  click copy the whole value, which is a good trick and the wrong
 *  one here now that the same click opens the source: selecting and
 *  opening on the same gesture meant doing both every time. Dragging
 *  across the text still selects it, and the modal shows the value
 *  in context for anyone who wants to copy it from there. */
function SecretCell({ value, onSource }: {
  value: string
  onSource: () => void
}) {
  return (
    <Tooltip title="Show the source this was found in" enterDelay={400}>
      <Box
        component="code"
        onClick={(e) => { e.stopPropagation(); onSource() }}
        sx={{
          fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
          fontSize: 11.5, color: neon.yellow,
          cursor: 'pointer',
          whiteSpace: 'nowrap', overflowX: 'auto', maxWidth: '100%',
          display: 'block',
          '&:hover': { textShadow: glow(neon.yellow, 0.6) },
          '&::-webkit-scrollbar': { height: 4 },
          '&::-webkit-scrollbar-thumb': {
            background: alpha(neon.muted, 0.4), borderRadius: 2,
          },
        }}>
        {value}
      </Box>
    </Tooltip>
  )
}

/** Not recorded, which is not the same as empty. */
function Unrecorded({ why }: { why: string }) {
  return (
    <Tooltip title={why}>
      <Box component="span" sx={{ color: alpha(neon.muted, 0.5), fontStyle: 'italic' }}>
        not recorded
      </Box>
    </Tooltip>
  )
}

/** One row of the single table: a host, a file, or a secret.
 *
 *  Three shapes in one list rather than three tables or a grid with
 *  master-detail. The MIT DataGrid cannot do master-detail at all
 *  (see CLAUDE.md), so expansion is done here and the grid is handed
 *  one finished page of rows — which is the same arrangement paging,
 *  sorting and filtering already use in this codebase.
 */
/** `covers` is every credential finding under this row: one id on a
 *  secret, its file's on a file, the host's on a host. It is what the
 *  proof column counts and what "prove these" names, so the number in
 *  the column and the number in the dialog cannot disagree. */
type Row =
  | { kind: 'host'; id: string; host: string; label: string
      files: number; secrets: number; worst: string
      covers: SecretRow[] }
  | { kind: 'file'; id: string; host: string; url: string
      path: string | null; secrets: number; worst: string
      covers: SecretRow[] }
  | { kind: 'secret'; id: string; depth: 2; row: SecretRow }

const SEV_RANK: Record<string, number> = {
  critical: 0, high: 1, medium: 2, low: 3, info: 4,
}

function worstOf(rows: SecretRow[]): string {
  return rows.map((r) => r.severity)
    .sort((a, b) => (SEV_RANK[a] ?? 9) - (SEV_RANK[b] ?? 9))[0] ?? 'info'
}

/** Which question the panel is answering.
 *
 *  `target` — where are the credentials: host, then the file inside
 *  it. The original view, and the right one for "what is exposed on
 *  this machine".
 *
 *  `type` — WHAT the credentials are: detector, then the host.
 *  This keeps a rare detector result visible even when generic
 *  entropy hits dominate.
 */
export type SecretGrouping = 'target' | 'type'

/** Group twice, by whichever pair the view asked for.
 *
 *  The file key is the URL plus the path inside it: one bundle can
 *  hold several source files and they are different places, which
 *  is the distinction the flat table lost.
 *
 *  Nothing is dropped for want of a key. A secret with no URL, no
 *  host or no detector gets a group saying so — "we do not know
 *  where this came from" is a thing the page has to be able to say,
 *  and silently omitting those rows would make the counts disagree
 *  with the Vulns tab.
 */
function group(rows: SecretRow[], by: SecretGrouping) {
  const out = new Map<string, Map<string, SecretRow[]>>()
  for (const r of rows) {
    const host = r.host || '(host not recorded)'
    const file = r.asset_url
      ? r.asset_url + (r.path ? ` · ${r.path}` : '')
      : '(origin not recorded)'
    const [outer, inner] = by === 'type'
      ? [r.detector || '(type not recorded)', host]
      : [host, file]
    if (!out.has(outer)) out.set(outer, new Map())
    const second = out.get(outer)!
    if (!second.has(inner)) second.set(inner, [])
    second.get(inner)!.push(r)
  }
  return out
}

/** Every stored credential on the estate, in clear.
 *
 *  A deliberate widening of what the single-finding Reveal keeps
 *  narrow, and the reasoning is on the endpoint. The short version:
 *  the work this serves is judging several hundred candidate
 *  secrets against each other, which one audited click at a time
 *  nobody actually does.
 *
 *  The server still refuses the values to a readonly account and
 *  writes an audit entry before answering, so "who could have seen
 *  this key" stays answerable.
 */
export function SecretsPanel({ project, onFinding, groupBy = 'target' }: {
  project: string | null
  onFinding: (vulnId: number) => void
  /** Which pair to group on. See `SecretGrouping` — the two tabs are
   *  the same credentials asked a different question, not two
   *  datasets, so they are one panel with one fetch. */
  groupBy?: SecretGrouping
}) {
  // Which secret's source is open lives in the URL (`?secret=<finding
  // id>`), so the window can be linked to, reloaded and closed with
  // Back. The verdict it shows is looked up from the rows below rather
  // than held beside the id: a pasted link has only the id, and the
  // list already carries the verdict for every secret on it.
  const [sourceId, setSourceId] = useRouteId('secret')
  const { canWrite } = useAuth()
  // What a click on the proof column asks for. Held as finding ids
  // rather than as a host or a file: "the credentials in this file"
  // is not a group the server can name, and naming it by host would
  // reach every OTHER finding on that host too — which is the whole
  // estate, not the credentials somebody is looking at.
  const [prove, setProve] = useState<
    { group: Group; total: number } | null>(null)

  // Server-side filter conditions, as the wire JSON the backend
  // expects. The secrets list is not server-paged (it is grouped in
  // the browser), so there is no `useServerTable` here — but the
  // same `filters` param works: the database narrows the set before
  // it ships, and "hide the false positives" works on this list the
  // same way it does on the findings table.
  //
  // In the bar as `?filter=` like the server tables' conditions, so a
  // link to "the secrets that are not false positives" lands on that
  // list. Memoised on the strings so the query key is stable.
  const routeFilter = useRouteParam('filter')
  const routeLogic = useRouteParam('logic')
  const secretFilters = useMemo<{ filters?: string; logic?: 'and' | 'or' }>(
    () => routeFilter
      ? { filters: routeFilter, logic: routeLogic === 'or' ? 'or' : 'and' }
      : {},
    [routeFilter, routeLogic])
  const setSecretFilters = (f: { filters?: string; logic?: 'and' | 'or' }) => {
    const r = parse(window.location.pathname, window.location.search)
    replace({ ...r, filter: f.filters || undefined,
              logic: f.filters && f.logic === 'or' ? 'or' : undefined })
  }

  const { data, isLoading, error } = useQuery({
    queryKey: ['secrets', project, secretFilters],
    queryFn: () => api.secrets(project ?? undefined, secretFilters),
    // Credentials, so they do not sit in the cache behind the
    // user's back after they navigate away.
    gcTime: 0,
    staleTime: 0,
  })

  // Which groups are open. They start OPEN: the reason to land on this
  // tab is to read the values, and a two-level collapse (type → file →
  // secret) that hides every value until both levels are expanded makes
  // the page look empty when it is full. The user can still collapse
  // groups they do not want; "Expand all / Collapse all" remains for
  // resetting.
  const [openHosts, setOpenHosts] = useState<Set<string>>(new Set())
  const [openFiles, setOpenFiles] = useState<Set<string>>(new Set())

  const toggle = (set: Set<string>, key: string,
                  put: (s: Set<string>) => void) => {
    const next = new Set(set)
    if (!next.delete(key)) next.add(key)
    put(next)
  }

  // Memoised on the response, not rebuilt per render: `stat` below
  // keys off it, and a dependency whose identity changes every time
  // is a memo that never hits and reads as though it does.
  const grouped = useMemo(() => group(data ?? [], groupBy), [data, groupBy])

  // When the data first arrives, open every group so the secrets are
  // visible without two clicks of expansion per row. Runs once: after
  // this the user's own toggles are their state and a refetch (filter
  // change) should not stomp them.
  const expandedRef = useRef(false)
  useEffect(() => {
    if (!data || data.length === 0 || expandedRef.current) return
    expandedRef.current = true
    setOpenHosts(new Set(grouped.keys()))
    const files = new Set<string>()
    for (const [h, fs] of grouped) {
      for (const f of fs.keys()) files.add(`${h}|${f}`)
    }
    setOpenFiles(files)
  }, [data, grouped])
  // One finished list, in the order it is read: host, then its
  // files when the host is open, then their secrets when the file
  // is. Sorted worst-first within each level so the thing worth
  // looking at is nearest the top of its group.
  const rows: Row[] = []
  // Grouped by type, the useful order is BIGGEST FIRST: the point of
  // that view is which kinds of credential this estate leaks, and a
  // detector with one hit is not the headline. Grouped by target it
  // stays alphabetical, because the question there is "find this
  // host" and hunting for a name in a frequency-ordered list is
  // worse than reading it in an ordered one.
  const outer = [...grouped].sort((a, b) => groupBy === 'type'
    ? [...b[1].values()].flat().length - [...a[1].values()].flat().length
      || a[0].localeCompare(b[0])
    : a[0].localeCompare(b[0]))
  for (const [label, files] of outer) {
    const all = [...files.values()].flat()
    rows.push({ kind: 'host', id: `h:${label}`, label,
                host: all[0]?.host ?? '',
                files: files.size, secrets: all.length,
                worst: worstOf(all), covers: all })
    if (!openHosts.has(label)) continue
    for (const [file, secrets] of [...files].sort((a, b) =>
        (SEV_RANK[worstOf(a[1])] ?? 9) - (SEV_RANK[worstOf(b[1])] ?? 9))) {
      const key = `${label}|${file}`
      const [url, path] = file.split(' · ')
      rows.push({ kind: 'file', id: `f:${key}`, host: label, url,
                  path: path ?? null, secrets: secrets.length,
                  worst: worstOf(secrets), covers: secrets })
      if (!openFiles.has(key)) continue
      for (const r of [...secrets].sort((a, b) =>
          (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9))) {
        rows.push({ kind: 'secret', id: `s:${r.vuln_id}`, depth: 2, row: r })
      }
    }
  }

  // What a row sorts BY, which is never the row's own value.
  //
  // This grid is a flattened tree -- host, then its files, then their
  // secrets -- and a flat sorter over it would put a secret above the
  // host it belongs to. So every row in a host's block reports the
  // HOST's value, which makes sorting mean "order the hosts by this"
  // and leaves the block intact: rows inside it compare equal, and
  // `Array.prototype.sort` has been stable since ES2019, so they keep
  // the order this function built them in. Descending reverses the
  // hosts and still does not reverse their contents.
  //
  // It also fixes the reason sorting did nothing at all: the columns
  // name `severity`, `detector`, `count` and `label`, and not one of
  // those is a field on these rows -- a secret's live under `row.`
  // and the group rows have `worst` and `secrets`. Every comparison
  // was reading undefined.
  // `useCallback`, because the columns memo depends on these. A
  // helper rebuilt every render is a dependency that changes every
  // render, and a memo that never hits reads exactly like one that
  // does.
  const hostOf = useCallback((r: Row) =>
    r.kind === 'secret' ? r.row.host ?? ''
      : r.kind === 'host' ? r.label : r.host, [])
  const stat = useMemo(() => {
    const m = new Map<string, { worst: number; secrets: number }>()
    for (const [host, files] of grouped) {
      const all = [...files.values()].flat()
      m.set(host, { worst: SEV_RANK[worstOf(all)] ?? 9, secrets: all.length })
    }
    return m
  }, [grouped])
  const by = useCallback(
    (pick: (s: { worst: number; secrets: number }) => number) =>
      (_raw: unknown, row: Row) => {
        const h = stat.get(hostOf(row))
        return h ? pick(h) : Number.MAX_SAFE_INTEGER
      }, [stat, hostOf])

  // Memoised: a fresh array every render makes every memo in
  // TableGrid keyed on `columns` recompute, and TanStack rebuild
  // its column model from them.
  const columns: ColumnDef<Row>[] = useMemo(() => [
    {
      field: 'label',
      headerName: groupBy === 'type'
        ? 'Type · host · secret' : 'Host · file · secret',
      flex: 4,
      minWidth: 360,
      valueGetter: (_v, row) => hostOf(row as Row),
      // One column for all three levels. Indentation is what makes
      // a flat grid read as a tree, and splitting the levels across
      // columns would leave two of them blank on every row.
      renderCell: (p) => {
        const r = p.row as Row
        if (r.kind === 'host') {
          return (
            <Box onClick={() => toggle(openHosts, r.label, setOpenHosts)}
              sx={{ cursor: 'pointer', color: neon.pink, fontWeight: 700,
                    fontSize: 12.5, display: 'flex', gap: 0.8,
                    alignItems: 'center',
                    '&:hover': { textShadow: glow(neon.pink, 0.7) } }}>
              <Box component="span" sx={{ fontSize: 10, width: 10 }}>
                {openHosts.has(r.label) ? '▾' : '▸'}
              </Box>
              {r.label}
            </Box>
          )
        }
        if (r.kind === 'file') {
          const key = `${r.host}|${r.url}${r.path ? ` · ${r.path}` : ''}`
          return (
            <Stack sx={{ pl: 2.2, minWidth: 0, py: 0.4 }} spacing={0}>
              <Box onClick={() => toggle(openFiles, key, setOpenFiles)}
                sx={{ cursor: 'pointer', color: neon.cyan, fontSize: 11.5,
                      display: 'flex', gap: 0.8, alignItems: 'center',
                      overflow: 'hidden', textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                      '&:hover': { textShadow: glow(neon.cyan, 0.6) } }}>
                <Box component="span" sx={{ fontSize: 10, width: 10 }}>
                  {openFiles.has(key) ? '▾' : '▸'}
                </Box>
                {r.url}
              </Box>
              {/* The file inside the bundle, when a source map gave
                  us one. A different fact from the URL: the URL is
                  what was served, this is where in it the value
                  sits. */}
              {r.path && (
                <Box sx={{ pl: 2.3, fontSize: 10.5,
                           color: alpha(neon.muted, 0.8),
                           overflow: 'hidden', textOverflow: 'ellipsis',
                           whiteSpace: 'nowrap' }}>
                  {r.path}
                </Box>
              )}
            </Stack>
          )
        }
        return (
          <Box sx={{ pl: 4.6, minWidth: 0 }}>
            <SecretCell value={r.row.secret}
              onSource={() => setSourceId(r.row.vuln_id)} />
          </Box>
        )
      },
    },
    {
      field: 'count', headerName: 'Secrets', width: 96,
      valueGetter: by((h) => h.secrets),
      renderCell: (p) => {
        const r = p.row as Row
        if (r.kind === 'secret') return null
        return (
          <Box sx={{ color: neon.text, fontSize: 11.5 }}>
            {r.secrets}
            {r.kind === 'host' && (
              <Box component="span" sx={{ color: alpha(neon.muted, 0.8),
                                          fontSize: 10.5 }}>
                {` in ${r.files} file${r.files === 1 ? '' : 's'}`}
              </Box>
            )}
          </Box>
        )
      },
    },
    {
      field: 'detector', headerName: 'Detector', width: 180,
      // Filters read the secrets themselves; a host or file row matches
      // when any secret under it does, so it stays as their parent.
      filterValue: (r: Row) => (r.kind === 'secret' ? [r.row] : r.covers)
        .map((c) => c.detector ?? ''),
      // Not sortable, and this is the honest answer rather than a
      // missing feature: a host block holds several detectors, so
      // "order the hosts by detector" has no value to order by. A
      // header that offered it would be offering a no-op, which is
      // what the whole table was doing before.
      sortable: false,
      renderCell: (p) => {
        const r = p.row as Row
        if (r.kind !== 'secret') return null
        const name = (
          <Box sx={{ color: alpha(neon.muted, 0.9), fontSize: 11 }}>
            {r.row.detector || <Unrecorded why="No detector recorded." />}
          </Box>
        )
        // `detector` is one name per kind of credential, whichever
        // scanner found it; the rule that actually fired (`np.jwt.1`)
        // is kept on hover rather than lost.
        return r.row.detector_rule
          ? <Tooltip title={`Scanner rule: ${r.row.detector_rule}`}>{name}</Tooltip>
          : name
      },
    },
    {
      // Validating a credential IS the proof question here: a key in
      // a file is a finding about a file, and "does it still work"
      // is a different claim that only a check can settle. Available
      // at every level, because the job is usually "prove this
      // file's worth of keys", not one at a time.
      field: 'poc', headerName: 'Proof', width: 150,
      sortable: false,
      type: 'singleSelect', valueOptions: ['proved', 'requested', 'not proved'],
      filterValue: (r: Row) => (r.kind === 'secret' ? [r.row] : r.covers)
        .map((c) => (c.poc_id !== null ? 'proved'
          : c.poc_requested ? 'requested' : 'not proved')),
      renderCell: (p) => {
        const r = p.row as Row
        const covers = r.kind === 'secret' ? [r.row] : r.covers
        const proved = covers.filter((c) => c.poc_id !== null).length
        const asked = covers.filter(
          (c) => c.poc_id === null && c.poc_requested).length
        return <ProofCell proofs={proved} requested={asked}
          total={covers.length}
          onProve={canWrite(project) ? () => setProve({
            group: { vuln_ids: covers.map((c) => c.vuln_id) },
            total: covers.length }) : undefined} />
      },
    },
    {
      // Live or not (issue #444). Validated per finding from the finding
      // itself; here so "which of these keys work" is one filter. A host
      // or file row counts the live ones under it.
      field: 'validation', headerName: 'Live?', width: 120,
      sortable: false,
      type: 'singleSelect', valueOptions: SECRET_VALIDATION.map((v) => v.value),
      filterValue: (r: Row) => (r.kind === 'secret' ? [r.row] : r.covers)
        .map((c) => c.validation ?? 'not_run'),
      renderCell: (p) => {
        const r = p.row as Row
        if (r.kind !== 'secret') {
          const live = r.covers.filter((c) => c.validation === 'valid').length
          return live ? (
            <Box sx={{ color: SECRET_VALIDATION_COLOR.valid, fontSize: 11 }}>
              {`${live} live`}
            </Box>
          ) : null
        }
        const v = r.row.validation ?? 'not_run'
        const c = SECRET_VALIDATION_COLOR[v] ?? neon.muted
        const via = (r.row.validation_contacted ?? []).join(', ')
        return (
          <Tooltip title={r.row.validator
            ? `${r.row.validator}${via ? ` → ${via}` : ''}` : ''}>
            <Chip size="small" label={SECRET_VALIDATION_LABEL[v] ?? v}
              sx={{ height: 20, fontSize: 10, bgcolor: alpha(c, 0.14),
                    color: c, border: `1px solid ${alpha(c, 0.55)}` }} />
          </Tooltip>
        )
      },
    },
    {
      // The verdict, settable in place (#542): on a secret, for that
      // secret's finding; on a host, type or file row, for every secret
      // under it -- which is how a file of forty test keys is marked in
      // one click instead of forty windows. Shown to a read-only account
      // too, without the buttons.
      field: 'triage', headerName: 'Triage', width: 210,
      sortable: false,
      type: 'singleSelect', valueOptions: TRIAGE.map((t) => t.value),
      filterValue: (r: Row) => (r.kind === 'secret' ? [r.row] : r.covers)
        .map((c) => c.triage || 'needs_investigating'),
      renderCell: (p) => {
        const r = p.row as Row
        const covers = r.kind === 'secret' ? [r.row] : r.covers
        return <TriageButtons canWrite={canWrite(project)}
          group={r.kind !== 'secret'}
          rows={covers.map((c) => ({ id: c.vuln_id, triage: c.triage }))} />
      },
    },
    {
      field: 'severity', headerName: 'Sev', width: 86,
      // The rank, not the word: sorted as a string, severity reads
      // critical, high, info, low, medium — "info" third, which is
      // actively misleading on a findings table.
      valueGetter: by((h) => h.worst),
      type: 'singleSelect',
      valueOptions: ['critical', 'high', 'medium', 'low', 'info'],
      // Sorted by rank, filtered by the word: "is critical" matched
      // nothing because the value compared was the number 0.
      filterValue: (r: Row) => (r.kind === 'secret' ? [r.row] : r.covers)
        .map((c) => c.severity),
      renderCell: (p) => {
        const r = p.row as Row
        // A group carries the worst of what is inside it, so a
        // collapsed host still says whether it is worth opening.
        const sev = r.kind === 'secret' ? r.row.severity : r.worst
        // On a secret row this is also the way to the finding behind
        // it. There used to be a `Finding` column for that and it was
        // a wide repeat of the title beside a label that already says
        // host, file and secret -- but it carried the only link, so
        // the link moves here rather than going with it.
        const open = r.kind === 'secret'
          ? () => onFinding(r.row.vuln_id) : undefined
        return (
          <Box onClick={open ? (e) => { e.stopPropagation(); open() } : undefined}
            title={open ? 'Show the full finding' : undefined}
            sx={{ color: SEV_COLOR[sev] ?? neon.muted, fontSize: 10.5,
                  letterSpacing: '0.08em', textTransform: 'uppercase',
                  opacity: r.kind === 'secret' ? 1 : 0.75,
                  cursor: open ? 'pointer' : 'default',
                  '&:hover': open
                    ? { textShadow: glow(SEV_COLOR[sev] ?? neon.muted, 0.7) }
                    : undefined }}>
            {sev}
          </Box>
        )
      },
    },
  ], [by, canWrite, groupBy, hostOf, onFinding, openFiles, openHosts,
      project, setSourceId])

  return (
    <>
    <DataTable
      // The rows here are a tree with collapsed branches, so the export is
      // built from the findings themselves. Credential values are left out.
      exportTable={async (matching) => {
        const all = await allPages(async (limit, offset) => ({
          items: await api.secrets(project ?? undefined, { ...secretFilters, limit, offset }) }))
        // The toolbar's search and column filters, as they read a secret row.
        const shown = matching(all.map((row): Row => (
          { kind: 'secret', id: `s:${row.vuln_id}`, depth: 2, row })))
          .flatMap(r => r.kind === 'secret' ? [r.row] : [])
        return {
          title: 'secrets',
          columns: ['Host', 'URL', 'Path', 'Line', 'Type', 'Title', 'Severity', 'Triage', 'Live', 'Proof', 'Project'],
          rows: shown.map(r => [r.host, r.asset_url, r.path, r.line, r.detector, r.title, r.severity, r.triage,
            r.live ?? r.validation, r.poc_state, r.project_code].map(v => String(v ?? ''))),
        }
      }}
      rows={rows}
      columns={columns as ColumnDef[]}
      loading={isLoading}
      error={error as Error | null}
      // Composed, because the list holds three kinds of row and a
      // host and a secret can no longer share a numeric id.
      getRowId={(r) => (r as Row).id}
      // No `kind`: that switch turns on add / bulk-edit / delete,
      // and this table is a reading of findings that live
      // elsewhere. Editing one here would edit nothing.
      tableId="secrets"
      project={project}
      canWrite={false}
      note={`${data?.length ?? 0} stored in clear across ${grouped.size} `
            + `host(s) — reading this list is written to the audit log`}
      extraActions={
        <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
          {/* Quick triage filter: hide false positives. The most
              common "I can't see what I want" on a secrets list is
              the same one as on the findings table. */}
          {secretFilters.filters ? (
            <Chip size="small" clickable onDelete={() => setSecretFilters({})}
              deleteIcon={<RestartAltIcon sx={{ fontSize: 13 }} />}
              label={`filtered · ${data?.length ?? 0} shown`}
              sx={{ height: 21, fontSize: 10, letterSpacing: '0.06em',
                    bgcolor: alpha(neon.yellow, 0.16), color: neon.yellow,
                    border: `1px solid ${alpha(neon.yellow, 0.5)}` }} />
          ) : (
            <Box onClick={() => setSecretFilters({
              filters: JSON.stringify([{ field: 'triage', op: 'doesNotEqual', value: 'false_positive' }]),
              logic: 'and' })}
              sx={{ cursor: 'pointer', fontSize: 11.5, color: neon.yellow,
                    '&:hover': { textShadow: glow(neon.yellow, 0.6) } }}>
              Hide false positives
            </Box>
          )}
          <Box
            onClick={() => {
              // Open everything, or shut everything. Two states and
              // no third: a control that half-opens is one nobody can
              // predict.
              if (openHosts.size) { setOpenHosts(new Set()); setOpenFiles(new Set()) }
              else {
                setOpenHosts(new Set(grouped.keys()))
                const files = new Set<string>()
                for (const [h, fs] of grouped) {
                  for (const f of fs.keys()) files.add(`${h}|${f}`)
                }
                setOpenFiles(files)
              }
            }}
            sx={{ cursor: 'pointer', fontSize: 11.5, color: neon.cyan,
                  '&:hover': { textShadow: glow(neon.cyan, 0.6) } }}>
            {openHosts.size ? 'Collapse all' : 'Expand all'}
          </Box>
        </Box>
      }
    />
    <SecretSourceModal
      vulnId={sourceId}
      triage={(data ?? []).find((d) => d.vuln_id === sourceId)?.triage ?? null}
      onClose={() => setSourceId(null)} />
    {project && (
      <ProveGroupDialog project={project} group={prove?.group ?? null}
        total={prove?.total}
        // Only here. Every row on this panel IS a stored credential,
        // so "does it still work" is a question that can be asked —
        // on the rollups it would be offered against open ports and
        // TLS findings, where it means nothing.
        credentials
        onClose={() => setProve(null)} />
    )}
    </>
  )
}
