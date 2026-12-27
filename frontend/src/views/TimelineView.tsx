/**
 * The engagement's timeline: everything that happened, newest first, in
 * UTC -- scans finishing, findings, hosts discovered, credentials, proofs,
 * shells caught, reports, and the notes and edits on each host.
 *
 * Paged and filtered in the database (`/api/timeline`): on a live
 * engagement this is tens of thousands of rows. Clicking a row opens
 * what it is about -- a scan's output, the finding, the PoC, the host --
 * in the same windows the rest of the app uses, so there is one way to
 * read each thing.
 */
import { allPages } from '../lib/tableExport'
import { useMemo, useState } from 'react'
import { Box, Chip, Tooltip, Typography, alpha } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { api, type TimelineItem } from '../lib/api'
import type { ColumnDef } from '../lib/columns'
import { DataTable } from '../components/DataTable'
import { useServerTable } from '../lib/useServerTable'
import { useHostModal } from '../components/HostModal'
import { VulnModal } from '../components/VulnModal'
import { PocModal } from '../components/PocModal'
import { TaskDetailModal } from '../components/GhostTasksTable'
import { push } from '../lib/route'
import { neon, themed } from '../theme'

const KIND: Record<TimelineItem['kind'], { label: string; color: string }> = themed(() => ({
  scan: { label: 'Scan', color: neon.cyan },
  finding: { label: 'Finding', color: neon.red },
  host: { label: 'Host', color: neon.pink },
  credential: { label: 'Credential', color: neon.orange },
  proof: { label: 'Proof', color: neon.purple },
  shell: { label: 'Shell', color: neon.green },
  report: { label: 'Report', color: neon.yellow },
  event: { label: 'Note / change', color: neon.muted },
}))

const SEV: Record<string, string> = themed(() => ({
  critical: neon.red, high: neon.orange, medium: neon.yellow, low: neon.cyan,
  info: neon.muted, failed: neon.red, done: neon.green,
}))

/** `2026-12-09 04:03:42 UTC`. UTC on purpose, and always: the timeline
 *  is read against Ghost logs, client change windows and other people's
 *  notes, and a local time differs between every one of them. */
export function utc(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')
}

type Open =
  | { kind: 'scan'; id: number }
  | { kind: 'finding'; id: number }
  | { kind: 'proof'; id: number; title: string }
  | null

export function TimelineView({ project }: { project: string | null }) {
  const host = useHostModal()
  const [open, setOpen] = useState<Open>(null)

  const table = useServerTable('timeline', {
    sort: 'at', order: 'desc', pageSize: 100,
    // Must match FILTERABLE on /api/timeline.
    filterable: ['kind', 'title', 'detail', 'host', 'status'],
  })

  const { data, isLoading, error } = useQuery({
    queryKey: ['timeline', project, table.query],
    queryFn: () => api.timelinePage({
      project: project!,
      q: table.query.q || undefined,
      order: table.query.order,
      filters: table.query.filters || undefined,
      logic: table.query.logic,
      limit: table.query.pageSize,
      offset: table.query.page * table.query.pageSize,
    }),
    enabled: !!project,
  })

  const rows = useMemo(
    () => (data?.items ?? []).map((r, i) => ({ ...r, id: `${r.kind}:${r.ref}:${r.at}:${i}` })),
    [data])

  const go = (r: TimelineItem) => {
    if (!project) return
    const n = Number(r.ref)
    switch (r.kind) {
      case 'scan': if (Number.isFinite(n)) setOpen({ kind: 'scan', id: n }); return
      case 'finding': if (Number.isFinite(n)) setOpen({ kind: 'finding', id: n }); return
      case 'proof':
        if (Number.isFinite(n)) setOpen({ kind: 'proof', id: n, title: r.title })
        return
      case 'shell':
        push({ view: 'c2', project, tab: r.status === 'open' ? 'live' : 'ended',
               expand: r.ref ?? undefined })
        return
      case 'report': push({ view: 'reports', project }); return
      default:
        if (r.host || r.ref) host.open(project, (r.host || r.ref)!)
    }
  }

  const columns: ColumnDef<TimelineItem>[] = useMemo(() => [
    {
      field: 'at', headerName: 'When (UTC)', width: 178,
      filterable: false,
      renderCell: (p) => (
        <Box sx={{ fontFamily: `'Share Tech Mono', monospace`, fontSize: 12,
                   color: neon.text }}>{utc(String(p.value))}</Box>
      ),
    },
    {
      field: 'kind', headerName: 'What', width: 130, sortable: false,
      type: 'singleSelect',
      valueOptions: (Object.keys(KIND) as TimelineItem['kind'][])
        .map((k) => ({ value: k, label: KIND[k].label })),
      renderCell: (p) => {
        const k = KIND[p.value as TimelineItem['kind']] ?? { label: String(p.value), color: neon.muted }
        return <Chip size="small" label={k.label} sx={{
          height: 19, fontSize: 10.5, color: k.color, bgcolor: alpha(k.color, 0.13) }} />
      },
    },
    {
      field: 'title', headerName: 'Event', flex: 2, minWidth: 260, sortable: false,
      renderCell: (p) => (
        <Tooltip title="Open">
          <Box sx={{ color: neon.text, cursor: 'pointer', overflow: 'hidden',
                     textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                     '&:hover': { color: neon.pink } }}>{p.value}</Box>
        </Tooltip>
      ),
    },
    {
      field: 'host', headerName: 'Host', flex: 1, minWidth: 180, sortable: false,
      renderCell: (p) => p.value ? (
        <Box onClick={(e) => { e.stopPropagation(); if (project) host.open(project, String(p.value)) }}
          sx={{ color: neon.pink, cursor: 'pointer', overflow: 'hidden',
                textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                fontFamily: `'Share Tech Mono', monospace`, fontSize: 12 }}>
          {p.value}
        </Box>
      ) : <Box sx={{ color: alpha(neon.muted, 0.5) }}>—</Box>,
    },
    {
      field: 'status', headerName: 'Status', width: 110, sortable: false,
      renderCell: (p) => p.value ? (
        <Box sx={{ color: SEV[String(p.value).toLowerCase()] ?? neon.muted,
                   fontSize: 12, fontWeight: 600 }}>{p.value}</Box>
      ) : null,
    },
    {
      field: 'detail', headerName: 'Detail', flex: 1, minWidth: 160, sortable: false,
      renderCell: (p) => (
        <Box sx={{ color: alpha(neon.muted, 0.95), fontSize: 12, overflow: 'hidden',
                   textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{p.value ?? ''}</Box>
      ),
    },
  ], [project, host])

  if (!project) {
    return (
      <Typography sx={{ p: 3, color: neon.muted }}>
        Pick an engagement to see its timeline.
      </Typography>
    )
  }

  return (
    <>
      <DataTable
        tableId="timeline"
        rows={rows}
        columns={columns as ColumnDef[]}
        loading={isLoading}
        error={error as Error | null}
        initialSort={{ field: 'at', sort: 'desc' }}
        server={table}
        exportAll={() => allPages((limit, offset) => api.timelinePage({
          project: project!, q: table.query.q || undefined, order: table.query.order,
          filters: table.query.filters || undefined, logic: table.query.logic, limit, offset,
        }))}
        project={project}
        onRowClick={(r) => go(r as unknown as TimelineItem)}
        note="Everything that happened on this engagement, newest first. Times are UTC. Click a row to open it."
      />
      {open?.kind === 'scan' && (
        <TaskDetailModal project={project} taskId={open.id} onClose={() => setOpen(null)} />
      )}
      {open?.kind === 'finding' && (
        <VulnModal id={open.id} onClose={() => setOpen(null)}
          onHost={(h: string) => { setOpen(null); host.open(project, h) }} />
      )}
      {open?.kind === 'proof' && (
        <PocModal project={project} pocId={open.id} title={open.title}
          onClose={() => setOpen(null)} />
      )}
    </>
  )
}
