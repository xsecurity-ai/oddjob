import { useMemo, type ReactNode } from 'react'
import { Box, Chip, Link, Typography } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../../components/DataTable'
import { SEVERITY_COLOR } from '../../lib/severity'
import { api, type JobDetail, type MissionDetail, type MissionRetest, type MissionTarget } from '../../lib/api'
import type { ColumnDef } from '../../lib/columns'
import { push } from '../../lib/route'
import { neon } from '../../theme'
import { when } from './format'

type Finding = MissionDetail['finding_list'][number]
type GhostTask = MissionDetail['tasks'][number]

const RANK = ['critical', 'high', 'medium', 'low', 'info']

function Severity({ value }: { value: string }) {
  const c = SEVERITY_COLOR[value] ?? neon.muted
  return <Chip size="small" variant="outlined" label={value} sx={{ color: c, borderColor: c }} />
}

function Host({ project, host }: { project: string; host: string }) {
  return <Link component="button" underline="hover"
    onClick={(e) => { e.stopPropagation(); push({ view: 'targets', project, host }) }}>{host}</Link>
}

/** Tables scroll in what is left of a column. */
export function Column({ children }: { children: ReactNode }) {
  return <Box sx={{ flex: 1, minHeight: 0, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
    {children}</Box>
}

const severity = {
  field: 'severity', headerName: 'Severity', width: 120,
  sortComparator: (a: string, b: string) => RANK.indexOf(b) - RANK.indexOf(a),
  renderCell: ({ value }: { value?: unknown }) => <Severity value={String(value)} />,
}

export function FindingsTab({ project, m, onOpen }: {
  project: string; m: MissionDetail; onOpen: (id: number) => void
}) {
  const columns = useMemo<ColumnDef<Finding>[]>(() => [
    severity,
    { field: 'title', headerName: 'Finding', flex: 2, minWidth: 240 },
    { field: 'host', headerName: 'Target', flex: 1, minWidth: 180,
      renderCell: ({ row }) => <Host project={project} host={row.host} /> },
  ], [project])
  const n = m.finding_list.length
  return <Column><DataTable rows={m.finding_list} columns={columns as ColumnDef[]} tableId="task-findings"
    project={project} initialSort={{ field: 'severity', sort: 'desc' }} onRowClick={(f: Finding) => onOpen(f.id)}
    note={!n ? 'It has filed no finding.'
      : m.findings > n ? `The newest ${n} of ${m.findings.toLocaleString()}.` : undefined} /></Column>
}

export function RetestsTab({ project, id, onOpen }: {
  project: string; id: number; onOpen: (vuln: number) => void
}) {
  const q = useQuery({
    queryKey: ['agent-missions', project, id, 'retests'],
    queryFn: () => api.missionRetests(project, id), refetchInterval: 30000,
  })
  const columns = useMemo<ColumnDef<MissionRetest>[]>(() => [
    { field: 'verdict', headerName: 'Result', width: 140,
      renderCell: ({ row }) => row.verdict?.replace('_', ' ') ?? 'not run yet' },
    severity,
    { field: 'finding', headerName: 'Finding', flex: 2, minWidth: 240 },
    { field: 'host', headerName: 'Target', flex: 1, minWidth: 180,
      renderCell: ({ row }) => <Host project={project} host={row.host} /> },
    { field: 'retested_at', headerName: 'Retested', width: 180,
      renderCell: ({ row }) => when(row.retested_at) },
  ], [project])
  return <Column><DataTable rows={q.data ?? []} columns={columns as ColumnDef[]} tableId="task-retests"
    project={project} loading={q.isLoading} error={q.error} onRowClick={(x: MissionRetest) => onOpen(x.vuln_id)}
    note={q.data && !q.data.length ? 'None of its findings has been retested.' : undefined} /></Column>
}

export function TargetsTab({ project, id }: { project: string; id: number }) {
  const q = useQuery({
    queryKey: ['agent-missions', project, id, 'targets'],
    queryFn: () => api.missionTargets(project, id), refetchInterval: 15000,
  })
  const columns = useMemo<ColumnDef<MissionTarget>[]>(() => [
    { field: 'host', headerName: 'Target', flex: 1, minWidth: 200,
      renderCell: ({ row }) => <Host project={project} host={row.host} /> },
    { field: 'added', headerName: 'Added by it', width: 140,
      renderCell: ({ row }) => (row.added ? 'Yes' : '') },
    { field: 'done', headerName: 'Scans finished', flex: 1.5, minWidth: 220,
      renderCell: ({ row }) => row.done.join(', ') },
    { field: 'waiting', headerName: 'Waiting', width: 100, type: 'number' },
    { field: 'failed', headerName: 'Failed', width: 90, type: 'number' },
    { field: 'findings', headerName: 'Findings', width: 100, type: 'number' },
    { field: 'last_at', headerName: 'Last scan', width: 180,
      renderCell: ({ row }) => when(row.last_at) },
  ], [project])
  return <Column><DataTable rows={q.data ?? []} columns={columns as ColumnDef[]} tableId="task-targets"
    project={project} loading={q.isLoading} error={q.error} getRowId={(t: MissionTarget) => t.host}
    note={q.data && !q.data.length ? 'It has not touched a target yet.' : undefined} /></Column>
}

const TASKS: ColumnDef<GhostTask>[] = [
  { field: 'id', headerName: 'Ghost task', width: 140 },
  { field: 'kind', headerName: 'Kind', width: 160 },
  { field: 'status', headerName: 'Status', width: 120 },
  { field: 'targets', headerName: 'Targets', flex: 1, minWidth: 220,
    renderCell: ({ row }) => row.targets.join(', ') || 'none named' },
  { field: 'created_at', headerName: 'Queued', width: 180, renderCell: ({ row }) => when(row.created_at) },
  { field: 'finished_at', headerName: 'Finished', width: 180, renderCell: ({ row }) => when(row.finished_at) },
]

/** What it was asked, what it still means to do, and the scans it queued. */
export function OverviewTab({ project, m, job }: {
  project: string; m: MissionDetail; job: JobDetail | undefined
}) {
  const facts = [
    [m.kind === 'session' ? 'Opened' : 'Queued', when(m.created_at)],
    ...(m.approved_by ? [['Start approved', m.approved_by]] : []),
    ...(m.started_at ? [['Started', when(m.started_at)]] : []),
    ['Last turn', when(m.last_turn_at)],
    ...(m.blocked_since ? [['Blocked since', when(m.blocked_since)]] : []),
    [m.finished_at ? 'Finished' : 'Deadline', when(m.finished_at ?? m.deadline)],
    ['Model', job?.connection ? `${job.connection} (${job.model})` : 'none yet'],
  ]
  return <Column>
    <Box sx={{ maxHeight: '45%', overflow: 'auto', mb: 1, flexShrink: 0 }}>
      <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
        {facts.map(([k, v]) => `${k}: ${v}`).join(' · ')}
      </Typography>
      <Typography component="h3" sx={{ mt: 1, fontSize: 13, fontWeight: 700 }}>Goals</Typography>
      {job?.goals.length
        ? <Box component="ul" sx={{ m: 0, pl: 2.5, fontSize: 12.5 }}>
            {job.goals.map((g) => <li key={g.id}><b>{g.status}</b>: {g.title}{g.evidence && ` (${g.evidence})`}</li>)}
          </Box>
        : <Typography sx={{ fontSize: 12.5, color: neon.muted }}>None set.</Typography>}
    </Box>
    <DataTable rows={m.tasks} columns={TASKS as ColumnDef[]} tableId="task-ghost-tasks" project={project}
      initialSort={{ field: 'id', sort: 'desc' }}
      note={!m.tasks.length ? 'It has queued no Ghost task.'
        : m.tasks.length >= 200 ? 'The newest 200.' : undefined} />
  </Column>
}
