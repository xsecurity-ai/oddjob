import { useMemo, useState, type ReactNode } from 'react'
import { Box, Link, MenuItem, TextField } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { JobStatus } from '../components/JobStatus'
import { JOB_STATUS } from '../lib/jobStatus'
import { api, type Mission } from '../lib/api'
import type { ColumnDef } from '../lib/columns'
import { SEVERITY_COLOR } from '../lib/severity'
import { neon } from '../theme'
import { compact, when } from './task/format'

const SCOPE = { project: 'Project', target: 'Target', service: 'Service' } as const

export const startedBy = (t: Mission) =>
  t.started_by === 'standing_order' ? 'Agentic testing' : t.owner ?? 'Somebody'

/** Every AI task: those across a project and those on one target or service. */
export function TaskList({ project, onOpen, actions }: {
  project: string | null
  onOpen: (t: Mission) => void
  actions?: ReactNode
}) {
  const [scope, setScope] = useState('')
  const [state, setState] = useState('')
  const tasks = useQuery({
    queryKey: ['agent-missions', project, 'list', scope, state],
    queryFn: () => api.tasks({ project, scope: scope || undefined, state: state || undefined }),
    refetchInterval: (q) => (q.state.data?.some((t) => t.open) ? 5000 : 30000),
  })
  const columns = useMemo<ColumnDef<Mission>[]>(() => {
    const count = (n: number, color?: string) => (
      <Box component="span" sx={{ color: n ? color : neon.muted }}>{n.toLocaleString()}</Box>)
    return [
      { field: 'id', headerName: 'Task', width: 75, type: 'number' },
      { field: 'state', headerName: 'Status', width: 150,
        renderCell: ({ row: t }) => <JobStatus status={t.state} /> },
      ...(project ? [] : [{ field: 'project_code', headerName: 'Project', width: 110 }]),
      { field: 'scope', headerName: 'Scope', width: 185 },
      { field: 'goal', headerName: 'Goal', flex: 2, minWidth: 200,
        // A button, so a keyboard reaches what the row click does.
        renderCell: ({ row: t }) => (
          <Link component="button" underline="hover" title={t.goal}
            onClick={(e) => { e.stopPropagation(); onOpen(t) }}
            sx={{ maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap', textAlign: 'left', color: 'inherit', font: 'inherit' }}>
            {t.goal.split('\n')[0]}
          </Link>
        ) },
      { field: 'started_by', headerName: 'Started by', width: 135,
        valueGetter: (_v, t) => startedBy(t) },
      { field: 'turns_used', headerName: 'Turns', width: 95, type: 'number',
        renderCell: ({ row: t }) => `${t.turns_used}/${t.max_turns}` },
      { field: 'tokens_used', headerName: 'Tokens', width: 90, type: 'number',
        renderCell: ({ row: t }) => compact(t.tokens_used) },
      { field: 'findings', headerName: 'Findings', width: 90, type: 'number',
        renderCell: ({ row: t }) => count(t.findings) },
      { field: 'critical', headerName: 'Critical', width: 85, type: 'number',
        renderCell: ({ row: t }) => count(t.critical, SEVERITY_COLOR.critical) },
      { field: 'high', headerName: 'High', width: 75, type: 'number',
        renderCell: ({ row: t }) => count(t.high, SEVERITY_COLOR.high) },
      { field: 'queue_place', headerName: 'In line', width: 80, type: 'number',
        renderCell: ({ row: t }) => t.queue_place ?? '' },
      { field: 'approvals_waiting', headerName: 'To approve', width: 120, type: 'number',
        renderCell: ({ row: t }) => count(t.approvals_waiting, neon.yellow) },
      { field: 'reason', headerName: 'Why it is where it is', flex: 1, minWidth: 200,
        valueGetter: (_v, t) => [t.reason, t.incomplete && 'Its target does not count as tested']
          .filter(Boolean).join('. ') },
      { field: 'created_at', headerName: 'Started', width: 170,
        renderCell: ({ row: t }) => when(t.created_at) },
    ]
  }, [project, onOpen])

  const rows = tasks.data ?? []
  const pick = (label: string, value: string, set: (v: string) => void, of: Record<string, string>) => (
    <TextField select size="small" label={label} value={value} sx={{ minWidth: 140 }}
      onChange={(e) => set(e.target.value)}>
      <MenuItem value="">All</MenuItem>
      {Object.entries(of).map(([k, v]) => <MenuItem key={k} value={k}>{v}</MenuItem>)}
    </TextField>
  )
  return (
    <DataTable rows={rows} columns={columns as ColumnDef[]} tableId="ai-tasks" project={project}
      loading={tasks.isLoading} error={tasks.error}
      initialSort={{ field: 'id', sort: 'desc' }} onRowClick={onOpen}
      note={rows.length >= 500 ? 'The 500 that are open or newest. Filter to see others.'
        : rows.length || !tasks.data ? undefined
          : scope || state ? 'No task matches these filters.'
            : 'No AI task yet. Start one with New task, or with the robot beside a target or a '
              + 'service. The Agentic testing standing order starts one for each target whose '
              + 'scans have finished.'}
      extraActions={<>
        {pick('Scope', scope, setScope, SCOPE)}
        {pick('Status', state, setState, JOB_STATUS)}
        {actions}
      </>} />
  )
}
