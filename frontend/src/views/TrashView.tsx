/** What was deleted from a project and can still be restored. */
import { useEffect, useMemo, useState } from 'react'
import {
  Alert, Box, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle, Link, Stack,
  TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type TrashItem, type TrashKind } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import { humanBytes } from '../lib/evidence'
import { push } from '../lib/route'
import { retentionLabel, restoreAll } from '../lib/trash'
import { useServerTable } from '../lib/useServerTable'
import { DataTable } from '../components/DataTable'
import { utc } from './TimelineView'
import { neon, themed } from '../theme'

const KIND: Record<TrashKind, { label: string; color: string }> = themed(() => ({
  target: { label: 'Target', color: neon.pink },
  finding: { label: 'Finding', color: neon.red },
  report: { label: 'Report', color: neon.yellow },
}))
const VIA: Record<TrashItem['via'], string> = {
  person: '', chat: 'chat', session: 'AI task', mcp: 'MCP', api_key: 'API key',
  rule: 'the false-positive rule',
}
const NAMES: Record<string, string> = {
  vulns: 'findings', web_addresses: 'web pages', web_response_headers: 'headers',
  target_logbook: 'log book entries', events: 'timeline entries', pocs: 'proofs',
  report_revisions: 'revisions', report_files: 'files',
}

/** "12 findings, 3 services": what an item brings back, biggest first. */
function contents(it: Pick<TrashItem, 'kind' | 'contents'>): string {
  const own = { target: 'targets', finding: 'vulns', report: 'reports' }[it.kind]
  return Object.entries(it.contents).filter(([t, n]) => n > 0 && t !== own)
    .sort((a, b) => b[1] - a[1])
    .map(([t, n]) => `${n.toLocaleString()} ${NAMES[t] ?? t.replace(/_/g, ' ')}`).join(', ')
}

export function TrashView({ project }: { project: string | null }) {
  const { canWrite, isAdmin } = useAuth()
  const qc = useQueryClient()
  const [picked, setPicked] = useState<number[]>([])
  const [purge, setPurge] = useState<{ ids: number[] | null; what: string } | null>(null)
  const [typed, setTyped] = useState('')
  const [merge, setMerge] = useState<{ id: number; into: string } | null>(null)
  const [said, setSaid] = useState<{ ok: boolean; lines: string[] } | null>(null)

  const table = useServerTable('trash', {
    sort: 'deleted_at', order: 'desc', pageSize: 100, filterable: [],
  })
  const { data, isLoading, error } = useQuery({
    queryKey: ['trash', project, table.query],
    queryFn: () => api.trashPage(project!, {
      q: table.query.q || undefined, sort: table.query.sort, order: table.query.order,
      limit: table.query.pageSize, offset: table.query.page * table.query.pageSize,
    }),
    enabled: !!project,
    // Something is being moved or restored: watch it finish.
    refetchInterval: (q) => q.state.data?.items.some((i) => i.state !== 'trashed') ? 3000 : false,
  })
  const { setTotal } = table
  useEffect(() => { setTotal(data?.total ?? 0) }, [setTotal, data?.total])

  const restore = useMutation({
    mutationFn: (v: { ids: number[]; merge?: boolean }) => restoreAll(project!, v.ids, v.merge),
    onSuccess: (r, v) => {
      const clash = v.ids.length === 1 ? r.failed.find((f) => f.merge_into) : undefined
      setMerge(clash ? { id: clash.id, into: clash.merge_into! } : null)
      setSaid(clash ? null : {
        ok: !r.failed.length,
        lines: [r.working ? `Restoring ${r.restored}. A big target takes a minute.`
                          : `${r.restored} restored.`, ...r.failed.map((f) => f.error)],
      })
      void qc.invalidateQueries()
    },
    onError: (e: Error) => setSaid({ ok: false, lines: [e.message] }),
  })
  const destroy = useMutation({
    mutationFn: (v: { ids: number[] | null; confirm: string }) =>
      api.trashPurge(project!, v.ids, v.confirm),
    onSuccess: (r) => {
      setPurge(null); setTyped('')
      setSaid({ ok: true, lines: [`${r.deleted} deleted permanently.`] })
      void qc.invalidateQueries({ queryKey: ['trash'] })
    },
  })

  const write = canWrite(project), admin = isAdmin(project)
  const { mutate: bring, isPending: bringing } = restore
  const columns: ColumnDef<TrashItem>[] = useMemo(() => [
    { field: 'kind', headerName: 'Type', width: 96,
      renderCell: (p) => {
        const k = KIND[p.value as TrashKind]
        return <Chip size="small" label={k.label} sx={{
          height: 19, fontSize: 10.5, color: k.color, bgcolor: alpha(k.color, 0.13) }} />
      } },
    { field: 'name', headerName: 'Name', flex: 2, minWidth: 220,
      renderCell: ({ row }) => (
        <Tooltip title={[contents(row), row.reason && `Reason: ${row.reason}`, row.error]
          .filter(Boolean).join(' · ')}>
          <Box sx={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {row.name}
            {row.kind === 'finding' && row.host && (
              <Box component="span" sx={{ color: neon.muted }}> on {row.host}</Box>
            )}
            {row.found_again && (
              <Box component="span" sx={{ color: neon.yellow }}> · found again</Box>
            )}
          </Box>
        </Tooltip>
      ) },
    { field: 'deleted_by', headerName: 'Deleted by', width: 170,
      renderCell: ({ row }) => (
        <Tooltip title={row.via_detail ?? ''}>
          <Box>{row.deleted_by ?? '—'}
            {VIA[row.via] && <Box component="span" sx={{ color: neon.muted }}> via {VIA[row.via]}</Box>}
          </Box>
        </Tooltip>
      ) },
    { field: 'deleted_at', headerName: 'Deleted (UTC)', width: 172,
      renderCell: (p) => <Box sx={{ fontSize: 12 }}>{utc(String(p.value))}</Box> },
    { field: 'purge_at', headerName: 'Purged (UTC)', width: 172, sortable: false,
      renderCell: ({ row }) => (
        <Box sx={{ fontSize: 12, color: row.closed_out ? neon.red : undefined }}>
          {row.state === 'moving' ? 'Still being moved'
            : row.state === 'restoring' ? 'Being restored' : utc(row.purge_at)}
        </Box>
      ) },
    { field: 'size_bytes', headerName: 'Size', width: 90, align: 'right',
      renderCell: (p) => humanBytes(Number(p.value)) },
    { field: 'id', headerName: '', width: 190, sortable: false,
      renderCell: ({ row }) => (
        <Stack direction="row" spacing={0.5} onClick={(e) => e.stopPropagation()}>
          {write && <Button size="small" disabled={row.state !== 'trashed' || bringing}
            onClick={() => bring({ ids: [row.id] })} sx={{ fontSize: 11, py: 0 }}>Restore</Button>}
          {admin && <Button size="small" disabled={row.state !== 'trashed'}
            onClick={() => setPurge({ ids: [row.id], what: row.name })}
            sx={{ fontSize: 11, py: 0, color: neon.red }}>Delete</Button>}
        </Stack>
      ) },
  ], [write, admin, bring, bringing])

  if (!project) {
    return <Typography sx={{ p: 3, color: neon.muted }}>Pick an engagement to see its trash.</Typography>
  }

  const kept = data && (data.retention_days
    ? `Kept for ${retentionLabel(data.retention_days)} after the delete, then removed for good.`
    : 'This project keeps no trash: a delete is permanent, and what is here goes at the next purge.')
  return (
    <>
      {data && (
        <Typography sx={{ px: 1.5, py: 0.75, fontSize: 12.5, color: neon.muted }}>
          {kept}{' '}{humanBytes(data.size_bytes)} in total.{' '}
          <Link component="button" sx={{ fontSize: 12.5, verticalAlign: 'baseline' }}
            onClick={() => push({ view: 'settings', project })}>
            {admin ? 'Change' : 'Settings'}
          </Link>
        </Typography>
      )}
      {said && (
        <Alert severity={said.ok ? 'success' : 'warning'} variant="outlined"
          sx={{ mx: 1, my: 0.5, fontSize: 12.5 }} onClose={() => setSaid(null)}>
          {said.lines.slice(0, 6).map((l, i) => <div key={i}>{l}</div>)}
          {said.lines.length > 6 && <div>and {said.lines.length - 6} more</div>}
        </Alert>
      )}
      <DataTable tableId="trash" rows={data?.items ?? []} columns={columns as ColumnDef[]}
        loading={isLoading} error={error as Error | null} server={table} project={project}
        initialSort={{ field: 'deleted_at', sort: 'desc' }}
        selectable={write} onSelectionChange={setPicked}
        extraActions={<>
          {write && picked.length > 0 && (
            <Button size="small" variant="outlined" disabled={bringing}
              onClick={() => bring({ ids: picked })} sx={{ fontSize: 11, py: 0.3 }}>
              Restore {picked.length}
            </Button>
          )}
          {admin && (data?.total ?? 0) > 0 && (
            <Button size="small" variant="outlined" sx={{ fontSize: 11, py: 0.3, color: neon.red }}
              onClick={() => setPurge(picked.length
                ? { ids: picked, what: `${picked.length} item${picked.length > 1 ? 's' : ''}` }
                : { ids: null, what: 'everything in the trash' })}>
              {picked.length ? `Delete ${picked.length} permanently` : 'Empty trash'}
            </Button>
          )}
        </>} />

      {merge && (
        <Dialog open onClose={() => setMerge(null)} maxWidth="xs" fullWidth>
          <DialogTitle sx={{ fontSize: 15 }}>{merge.into} is in the project again</DialogTitle>
          <DialogContent>
            <Typography sx={{ fontSize: 13 }}>
              Merging moves the deleted one's services, findings, proofs, web pages and timeline
              into the one that is there now. What a merge does not carry, such as screenshots
              and DNS records, is not restored. To get it back exactly as it was, cancel and
              delete the new one first.
            </Typography>
          </DialogContent>
          <DialogActions>
            <Button size="small" onClick={() => setMerge(null)} sx={{ color: neon.muted }}>Cancel</Button>
            <Button size="small" disabled={bringing}
              onClick={() => bring({ ids: [merge.id], merge: true })}>Restore and merge</Button>
          </DialogActions>
        </Dialog>
      )}
      {purge && (
        <Dialog open onClose={() => setPurge(null)} maxWidth="xs" fullWidth>
          <DialogTitle sx={{ fontSize: 15, color: neon.red }}>Delete {purge.what} permanently?</DialogTitle>
          <DialogContent>
            <Typography sx={{ fontSize: 13, mb: purge.ids ? 0 : 2 }}>
              This removes it from the database with everything it held, and can't be undone.
              Backups made before now still have it.
            </Typography>
            {!purge.ids && (
              <TextField size="small" fullWidth autoFocus label={`Type ${project} to confirm`}
                value={typed} onChange={(e) => setTyped(e.target.value)} />
            )}
            {destroy.error && <Alert severity="error" sx={{ mt: 1.5 }}>{destroy.error.message}</Alert>}
          </DialogContent>
          <DialogActions>
            <Button size="small" onClick={() => setPurge(null)} sx={{ color: neon.muted }}>Cancel</Button>
            <Button size="small" sx={{ color: neon.red }}
              disabled={destroy.isPending || (!purge.ids && typed.trim() !== project)}
              onClick={() => destroy.mutate({ ids: purge.ids, confirm: typed.trim() })}>
              Delete permanently
            </Button>
          </DialogActions>
        </Dialog>
      )}
    </>
  )
}
