import { allPages } from '../lib/tableExport'
import { useEffect, useMemo, useState, type ReactNode } from 'react'
import {
  Box, Button, Chip, Dialog, DialogContent, DialogTitle, IconButton, Menu, MenuItem,
  Stack, ToggleButton, ToggleButtonGroup, Tooltip, alpha,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import MoreVertIcon from '@mui/icons-material/MoreVert'
import LaunchIcon from '@mui/icons-material/Launch'
import type { ColumnDef } from '../lib/columns'
import { api, type Collateral, type CollateralKind } from '../lib/api'
import { DataTable } from './DataTable'
import { MoveToCollateral } from './MoveToCollateral'
import { useServerTable } from '../lib/useServerTable'
import { neon, glow, themed } from '../theme'

/** The three kinds of thing a scan turns up that is not a target, and
 *  the colour each wears in the Asset cell. Deliberately the same
 *  palette the rest of Targets uses for kind: an FQDN here and an
 *  in-scope FQDN there are the same sort of thing, in or out. */
const KIND: Record<CollateralKind, { label: string; color: string }> = themed(() => ({
  fqdn: { label: 'FQDN', color: neon.cyan },
  ip: { label: 'IP', color: neon.green },
  cloud: { label: 'CLOUD', color: neon.purple },
}))

const mono = {
  fontFamily: 'ui-monospace, Menlo, monospace',
  overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
} as const

/** Wrap every occurrence of `needle` in the evidence text so the
 *  operator sees WHERE the asset was named, not just that it was. Case
 *  is ignored because a hostname in a cert or a JS bundle is not
 *  reliably the case the lookup normalised it to. */
function Highlighted({ text, needle }: { text: string; needle: string | null }) {
  if (!needle) return <>{text}</>
  const out: ReactNode[] = []
  const hay = text.toLowerCase()
  const n = needle.toLowerCase()
  let i = 0
  let key = 0
  for (;;) {
    const at = hay.indexOf(n, i)
    if (at === -1) { out.push(text.slice(i)); break }
    if (at > i) out.push(text.slice(i, at))
    out.push(
      <mark key={key++}
        style={{ background: alpha(neon.yellow, 0.35), color: neon.text,
                 padding: '0 1px', borderRadius: 2 }}>
        {text.slice(at, at + needle.length)}
      </mark>,
    )
    i = at + needle.length
  }
  return <>{out}</>
}

/** The evidence behind one collateral row — the DNS answer that named
 *  the IP, or the slice of the page asset that named the bucket —
 *  fetched only when its provenance is clicked. Says out loud when
 *  nothing is stored to open rather than showing an empty box. */
function EvidenceDialog({ project, id, onClose }: {
  project: string; id: number; onClose: () => void
}) {
  const { data, isLoading, error } = useQuery({
    queryKey: ['collateral-evidence', project, id],
    queryFn: () => api.collateralEvidence(project, id),
  })
  const where = data?.page_url || data?.asset_url || data?.file_path || null
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth
      slotProps={{ paper: { sx: {
        backgroundColor: alpha(neon.paper, 0.98), backgroundImage: 'none',
        border: `1px solid ${alpha(neon.cyan, 0.4)}`,
      } } }}>
      <DialogTitle sx={{ fontSize: 13, color: neon.cyan, py: 1.2 }}>
        {data?.source_label ?? 'Evidence'}
        {where && (
          <Box sx={{ ...mono, fontSize: 11, color: alpha(neon.muted, 0.9), mt: 0.3 }}>
            {where}
          </Box>
        )}
      </DialogTitle>
      <DialogContent dividers sx={{ borderColor: alpha(neon.cyan, 0.2) }}>
        {isLoading && (
          <Box sx={{ fontSize: 12, color: neon.muted }}>Loading evidence…</Box>
        )}
        {error && (
          <Box sx={{ fontSize: 12, color: neon.red }}>
            Could not load the evidence for this row.
          </Box>
        )}
        {data && data.evidence_kind === 'none' && (
          // Not an error and not an empty result: the row was recorded
          // by a path that kept no openable evidence. Saying so beats a
          // blank panel that reads as a failure.
          <Box sx={{ fontSize: 12, color: alpha(neon.muted, 0.9), fontStyle: 'italic' }}>
            No stored evidence to open for this sighting — it was recorded
            with its source and reason only.
          </Box>
        )}
        {data && data.text != null && (
          <Box component="pre"
            sx={{ m: 0, fontFamily: 'ui-monospace, Menlo, monospace',
                  fontSize: 11.5, color: alpha(neon.text, 0.92),
                  whiteSpace: 'pre-wrap', wordBreak: 'break-word',
                  maxHeight: '55vh', overflow: 'auto' }}>
            <Highlighted text={data.text} needle={data.match_text} />
          </Box>
        )}
      </DialogContent>
    </Dialog>
  )
}

/**
 * Collateral Damage — every FQDN, IP and cloud identifier a scan found
 * that is NOT an in-scope target.
 *
 * These are the sightings the scope refused: a reverse lookup that
 * returned a name outside the allowlist, a page asset that named a
 * bucket in nobody's account, an A record for a host we were not
 * authorised to touch. The engagement saw them and said "not mine" —
 * and until now said it only in passing. Here they are kept, with
 * where each was found and whether it was EXPLICITLY barred (matched an
 * out-of-scope rule) as opposed to merely outside the in-scope list.
 *
 * The two are different answers and the column says which: an operator
 * deciding whether a thing is fair game needs to know the difference
 * between "we ruled this out" and "we never ruled on it".
 *
 * Read-only against the network: every row was decided from lookups and
 * captures already on record. The row actions only move scope lines
 * around; nothing here resolves or fetches anything.
 */
export function CollateralPanel({ project, canWrite }: {
  project: string | null; canWrite: boolean
}) {
  const qc = useQueryClient()
  const [kind, setKind] = useState<'all' | CollateralKind>('all')
  const [menu, setMenu] = useState<{ el: HTMLElement; row: Collateral } | null>(null)
  const [evidence, setEvidence] = useState<number | null>(null)
  const [adding, setAdding] = useState(false)

  const table = useServerTable('collateral', {
    sort: 'last_seen', order: 'desc', pageSize: 100,
    // Must match what GET /api/collateral will sort by; a column left
    // out is shown but not offered as a sort.
    filterable: ['value', 'kind', 'source'],
  })

  const { data, isLoading, error } = useQuery({
    queryKey: ['collateral', project, kind, table.query],
    queryFn: () => api.collateral({
      project: project ?? undefined,
      kind: kind === 'all' ? undefined : kind,
      q: table.query.q || undefined,
      sort: table.query.sort,
      order: table.query.order,
      limit: table.query.pageSize,
      offset: table.query.page * table.query.pageSize,
    }),
    placeholderData: (prev) => prev,
  })

  const scope = useMutation({
    mutationFn: ({ value, included }: { value: string; included: boolean }) =>
      api.addProjectScope(project ?? '', { lines: [value], included }),
    // The server re-checks scope on read, so taking a value in-scope
    // drops it from this list on its own; barring it flips its column.
    onSuccess: () => qc.invalidateQueries({ queryKey: ['collateral', project] }),
  })

  const back = useMutation({
    mutationFn: async (host: string) => {
      const r = await api.moveFromCollateral(project ?? '', [host])
      const why = Object.values(r.refused)[0]
      if (why) throw new Error(why)
    },
    onSuccess: () => {
      for (const k of ['collateral', 'targets', 'scope-violations'])
        void qc.invalidateQueries({ queryKey: [k] })
    },
  })

  // Stable setters off `table`: it builds a new object each render, so
  // depending on the whole thing re-runs these every render.
  const { setTotal, setPage } = table
  useEffect(() => { setTotal(data?.total ?? 0) }, [setTotal, data?.total])
  // The kind chooser and the project each change the result set, so a
  // page number from the old one points at nothing.
  useEffect(() => { setPage(0) }, [setPage, kind, project])

  const rows = data?.items ?? []
  const { mutate: setScope } = scope

  const columns: ColumnDef<Collateral>[] = useMemo(() => [
    {
      field: 'value', headerName: 'Asset', flex: 2, minWidth: 240,
      renderCell: (p) => {
        const r = p.row as Collateral
        const k = KIND[r.kind]
        return (
          <Stack direction="row" spacing={1}
            sx={{ alignItems: 'center', minWidth: 0 }}>
            <Chip size="small"
              label={r.kind === 'cloud' && r.provider
                ? r.provider.toUpperCase() : k.label}
              sx={{ height: 17, fontSize: 9.5, letterSpacing: '0.06em',
                    color: k.color, borderColor: alpha(k.color, 0.5),
                    bgcolor: alpha(k.color, 0.08) }}
              variant="outlined" />
            <Box sx={{ ...mono, fontSize: 11.5, color: alpha(neon.text, 0.95) }}>
              {r.value}
            </Box>
          </Stack>
        )
      },
    },
    {
      // "Where found". Clickable when there is evidence to open; a
      // flat label when the sighting kept only its source + reason.
      field: 'source', headerName: 'Resource / where found', flex: 2,
      minWidth: 240, sortable: true,
      renderCell: (p) => {
        const r = p.row as Collateral
        const detail = r.moved_at
          ? [`moved by ${r.moved_by ?? 'unknown'}`, r.moved_reason,
             r.target_host && `${r.vulns} finding${r.vulns === 1 ? '' : 's'} kept`]
            .filter(Boolean).join(' · ')
          : r.seen_near
          ? `near ${r.seen_near}`
          : (r.page_url || r.file_path || '')
        const body = (
          <Stack spacing={0} sx={{ py: 0.4, minWidth: 0 }}>
            <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center' }}>
              <Box sx={{ fontSize: 11.5,
                         color: r.has_evidence ? neon.cyan : alpha(neon.text, 0.8) }}>
                {r.source_label}
              </Box>
              {r.has_evidence && (
                <LaunchIcon sx={{ fontSize: 12, color: alpha(neon.cyan, 0.8) }} />
              )}
            </Stack>
            {detail && (
              <Box sx={{ ...mono, fontSize: 10.5, color: alpha(neon.muted, 0.85) }}>
                {detail}
              </Box>
            )}
          </Stack>
        )
        if (!r.has_evidence) return body
        return (
          <Tooltip title="Open the evidence that found this asset">
            <Box role="button" tabIndex={0}
              onClick={(e) => { e.stopPropagation(); setEvidence(r.id) }}
              sx={{ cursor: 'pointer', minWidth: 0,
                    '&:hover': { textShadow: glow(neon.cyan, 0.4) } }}>
              {body}
            </Box>
          </Tooltip>
        )
      },
    },
    {
      field: 'barred', headerName: 'Explicitly Out of Scope', width: 190,
      sortable: false,
      renderCell: (p) => {
        const r = p.row as Collateral
        return (
          <Tooltip title={r.barred
            ? 'Matched an explicit out-of-scope rule — ruled out, not fair game.'
            : 'Outside the in-scope list, but no rule bars it. Discovered, not ruled on.'}>
            <Box sx={{ fontSize: 11, letterSpacing: '0.06em', cursor: 'help',
                       textTransform: 'uppercase', fontWeight: r.barred ? 700 : 400,
                       color: r.barred ? neon.orange : alpha(neon.muted, 0.85) }}>
              {r.barred ? 'true' : 'false'}
            </Box>
          </Tooltip>
        )
      },
    },
    {
      field: 'actions', headerName: '', width: 56, sortable: false,
      filterable: false,
      renderCell: (p) => {
        const r = p.row as Collateral
        return (
          <IconButton size="small" aria-label={`actions for ${r.value}`}
            disabled={!canWrite}
            onClick={(e) => { e.stopPropagation(); setMenu({ el: e.currentTarget, row: r }) }}>
            <MoreVertIcon sx={{ fontSize: 17,
              color: canWrite ? neon.muted : alpha(neon.muted, 0.4) }} />
          </IconButton>
        )
      },
    },
  ], [canWrite])

  return (
    <Stack sx={{ height: '100%', minHeight: 0 }}>
      <Stack direction="row" spacing={1.5}
        sx={{ alignItems: 'center', px: 2, py: 1 }}>
        <ToggleButtonGroup size="small" exclusive value={kind}
          onChange={(_, v) => v && setKind(v)}
          sx={{ '& .MuiToggleButton-root': {
            fontSize: 10.5, letterSpacing: '0.08em', py: 0.3, px: 1.1,
            color: neon.muted, borderColor: alpha(neon.muted, 0.3),
            '&.Mui-selected': { color: neon.cyan,
              bgcolor: alpha(neon.cyan, 0.12), borderColor: alpha(neon.cyan, 0.5) } } }}>
          <ToggleButton value="all">All</ToggleButton>
          <ToggleButton value="fqdn">FQDNs</ToggleButton>
          <ToggleButton value="ip">IPs</ToggleButton>
          <ToggleButton value="cloud">Cloud</ToggleButton>
        </ToggleButtonGroup>
        <Box sx={{ flex: 1 }} />
        {project && canWrite && (
          <Button size="small" onClick={() => setAdding(true)} sx={{ fontSize: 11 }}>
            Add a name
          </Button>
        )}
      </Stack>

      {/* A flex column, so DataTable (a flex child) can own the rest of
          the height and scroll to its last row. */}
      <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
        <DataTable
          rows={rows}
          columns={columns as ColumnDef[]}
          loading={isLoading}
          error={(error ?? scope.error ?? back.error) as Error | null}
          server={table}
          exportAll={() => allPages((limit, offset) => api.collateral({
            project: project ?? undefined, kind: kind === 'all' ? undefined : kind,
            q: table.query.q || undefined, sort: table.query.sort, order: table.query.order,
            limit, offset,
          }))}
          getRowId={(r) => (r as Collateral).id}
          tableId="collateral"
          project={project}
          canWrite={false}
          note={!project
            ? 'Pick an engagement to see what it found outside scope'
            : (canWrite ? undefined : 'read-only')} />
      </Box>

      <Menu open={!!menu} onClose={() => setMenu(null)}
        anchorEl={menu?.el ?? null}
        slotProps={{ paper: { sx: {
          backgroundColor: alpha(neon.paper, 0.98), backgroundImage: 'none',
          border: `1px solid ${alpha(neon.cyan, 0.4)}`,
        } } }}>
        <MenuItem
          onClick={() => {
            if (menu) setScope({ value: menu.row.value, included: true })
            setMenu(null)
          }}
          sx={{ fontSize: 12.5, color: neon.green }}>
          Add in scope
        </MenuItem>
        <MenuItem
          onClick={() => {
            if (menu) setScope({ value: menu.row.value, included: false })
            setMenu(null)
          }}
          sx={{ fontSize: 12.5, color: neon.orange }}>
          Add out of scope
        </MenuItem>
        {menu?.row.moved_at && (
          <MenuItem
            onClick={() => {
              back.mutate(menu.row.target_host ?? menu.row.value)
              setMenu(null)
            }}
            sx={{ fontSize: 12.5 }}>
            {menu.row.target_host ? 'Move back to targets' : 'Remove from this list'}
          </MenuItem>
        )}
      </Menu>

      {adding && project && (
        <MoveToCollateral project={project} hosts={null} onClose={() => setAdding(false)} />
      )}
      {evidence != null && project && (
        <EvidenceDialog project={project} id={evidence}
          onClose={() => setEvidence(null)} />
      )}
    </Stack>
  )
}
