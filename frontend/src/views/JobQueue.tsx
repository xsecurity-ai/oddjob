import { useMemo, useState, type ReactNode } from 'react'
import {
  Alert, Box, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle, Link, MenuItem,
  Stack, TextField, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { api, type Job, type JobDetail, type JobGoal } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import { neon } from '../theme'

const message = (e: unknown) => (e instanceof Error ? e.message : String(e))
const when = (v: string | null) => (v ? new Date(v).toLocaleString() : '—')

const STATUS: Record<Job['status'], string> = {
  queued: 'Queued', running: 'Running', sleeping: 'Sleeping',
  waiting_approval: 'Waiting approval', paused: 'Paused', completed: 'Completed',
  failed: 'Failed', cancelled: 'Cancelled',
}
const COLOR: Record<Job['status'], string> = {
  queued: neon.muted, running: neon.cyan, sleeping: neon.purple, waiting_approval: neon.yellow,
  paused: neon.yellow, completed: neon.green, failed: neon.red, cancelled: neon.muted,
}
const TYPE: Record<string, string> = {
  chat: 'Chat', mission: 'Task', session: 'Session', proof: 'Proof',
  validation: 'Validation', triage: 'Triage',
}
const ENDED = new Set(['completed', 'failed', 'cancelled'])

function Status({ status }: { status: Job['status'] }) {
  return <Chip size="small" variant="outlined" label={STATUS[status]}
    sx={{ color: COLOR[status], borderColor: COLOR[status] }} />
}

/** Every piece of AI work: what runs, what waits and why, and what ended. */
export function JobQueue({ project, actions, onOpenTask }: {
  project: string | null
  actions?: ReactNode
  onOpenTask: (missionId: number) => void
}) {
  const [status, setStatus] = useState('')
  const [type, setType] = useState('')
  const [open, setOpen] = useState<number | null>(null)
  const jobs = useQuery({
    queryKey: ['jobs', project, status, type],
    queryFn: () => api.jobs({ project, status: status || undefined, type: type || undefined,
                              limit: 500 }),
    refetchInterval: (q) => (q.state.data?.items.some((j) => !ENDED.has(j.status)) ? 5000 : 30000),
  })
  const columns = useMemo<ColumnDef<Job>[]>(() => [
    { field: 'status', headerName: 'Status', width: 150,
      renderCell: ({ row: j }) => <Status status={j.status} /> },
    { field: 'type', headerName: 'Type', width: 100,
      renderCell: ({ row: j }) => TYPE[j.type] ?? j.type },
    ...(project ? [] : [{ field: 'project_code', headerName: 'Project', width: 120 }]),
    { field: 'title', headerName: 'Work', flex: 2, minWidth: 240,
      // A button, so a keyboard reaches what the row click does.
      renderCell: ({ row: j }) => (
        <Link component="button" underline="hover" onClick={() => setOpen(j.id)}
          sx={{ maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis',
                whiteSpace: 'nowrap', textAlign: 'left', color: 'inherit', font: 'inherit' }}>
          {j.title}
        </Link>
      ) },
    { field: 'target', headerName: 'Target', width: 160 },
    { field: 'ghost', headerName: 'Ghost', width: 130 },
    { field: 'connection', headerName: 'Model connection', width: 150 },
    { field: 'waiting_for', headerName: 'Why waiting', flex: 1.5, minWidth: 220 },
    { field: 'queued_at', headerName: 'Queued', width: 170,
      renderCell: ({ row: j }) => when(j.queued_at) },
    { field: 'started_at', headerName: 'Started', width: 170,
      renderCell: ({ row: j }) => when(j.started_at) },
    { field: 'finished_at', headerName: 'Finished', width: 170,
      renderCell: ({ row: j }) => when(j.finished_at) },
    { field: 'tokens', headerName: 'Tokens', width: 100, type: 'number' },
  ], [project])

  const data = jobs.data
  return (<>
    <DataTable rows={data?.items ?? []} columns={columns as ColumnDef[]} tableId="agent-jobs"
      project={project} loading={jobs.isLoading} error={jobs.error}
      initialSort={{ field: 'queued_at', sort: 'desc' }}
      onRowClick={(j: Job) => setOpen(j.id)}
      note={data ? `${data.running} of ${data.max_parallel} AI slots in use` : undefined}
      extraActions={<>
        <TextField select size="small" label="Status" value={status} sx={{ minWidth: 170 }}
          onChange={(e) => setStatus(e.target.value)}>
          <MenuItem value="">All</MenuItem>
          {Object.entries(STATUS).map(([k, v]) => (
            <MenuItem key={k} value={k}>{v} ({data?.counts[k] ?? 0})</MenuItem>
          ))}
        </TextField>
        <TextField select size="small" label="Type" value={type} sx={{ minWidth: 130 }}
          onChange={(e) => setType(e.target.value)}>
          <MenuItem value="">All</MenuItem>
          {Object.entries(TYPE).map(([k, v]) => <MenuItem key={k} value={k}>{v}</MenuItem>)}
        </TextField>
        {actions}
      </>} />
    {open !== null && <JobDialog key={open} id={open} onClose={() => setOpen(null)}
      onOpenTask={onOpenTask} />}
  </>)
}

const LINE = { fontSize: 12.5, whiteSpace: 'pre-wrap', wordBreak: 'break-word' } as const

function JobDialog({ id, onClose, onOpenTask }: {
  id: number; onClose: () => void; onOpenTask: (missionId: number) => void
}) {
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  const [note, setNote] = useState('')
  const [goal, setGoal] = useState('')
  const [evidence, setEvidence] = useState<Record<number, string>>({})
  const job = useQuery({
    queryKey: ['jobs', 'one', id], queryFn: () => api.job(id), refetchInterval: 5000,
  })
  const act = useMutation({
    mutationFn: (run: () => Promise<JobDetail>) => run(),
    onSuccess: (j) => { qc.setQueryData(['jobs', 'one', id], j); void qc.invalidateQueries({ queryKey: ['jobs'] }) },
  })
  const j = job.data
  const may = !!j && canWrite(j.project_code)
  const live = !!j && !ENDED.has(j.status)
  const task = j?.mission_id != null
  const failed = job.error ?? act.error

  const goalRow = (g: JobGoal) => (
    <Stack key={g.id} direction="row" spacing={1} useFlexGap sx={{ alignItems: 'center', flexWrap: 'wrap', mb: 0.5 }}>
      <Chip size="small" variant="outlined" label={g.status} />
      <Typography sx={{ ...LINE, flex: 1 }}>
        {g.title}{g.evidence ? ` — ${g.evidence}` : ''}
      </Typography>
      {may && g.status === 'open' && <>
        <TextField size="small" label="Evidence" value={evidence[g.id] ?? ''}
          onChange={(e) => setEvidence({ ...evidence, [g.id]: e.target.value })} />
        <Button size="small" disabled={act.isPending || !evidence[g.id]?.trim()}
          onClick={() => act.mutate(() => api.setJobGoal(id, g.id, 'met', evidence[g.id]))}>Met</Button>
        <Button size="small" color="inherit" disabled={act.isPending}
          onClick={() => act.mutate(() => api.setJobGoal(id, g.id, 'dropped'))}>Drop</Button>
      </>}
    </Stack>
  )

  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
        {j && <Status status={j.status} />}
        <span>{j ? `${TYPE[j.type] ?? j.type} ${j.id}` : 'Job'}</span>
      </DialogTitle>
      <DialogContent>
        <Stack spacing={2}>
          {failed && <Alert severity="error">{message(failed)}</Alert>}
          {j && <>
            <Typography sx={{ whiteSpace: 'pre-wrap' }}>{j.title}</Typography>
            {j.waiting_for && <Alert severity="info" variant="outlined">{j.waiting_for}</Alert>}
            <Typography sx={{ ...LINE, color: neon.muted }}>
              {[j.project_code, j.target, j.ghost && `Ghost ${j.ghost}`,
                j.connection && `${j.connection} (${j.model})`,
                `${j.tokens.toLocaleString()} tokens`, `queued ${when(j.queued_at)}`,
                j.started_at && `started ${when(j.started_at)}`,
                j.finished_at && `finished ${when(j.finished_at)}`,
                j.wake_at && `looked at again ${when(j.wake_at)}`].filter(Boolean).join(' · ')}
            </Typography>
            {j.leases.length > 0 && <Typography sx={LINE}>
              {j.leases.map((l) => `Holds ${l.target} until ${when(l.expires_at)}`).join('; ')}
            </Typography>}

            <Box>
              <Typography variant="subtitle2" sx={{ mb: 0.5 }}>Goals</Typography>
              {j.goals.length ? j.goals.map(goalRow)
                : <Typography sx={{ ...LINE, color: neon.muted }}>None set.</Typography>}
              {may && live && <Stack direction="row" spacing={1} sx={{ mt: 1 }}>
                <TextField size="small" fullWidth label="New goal" value={goal}
                  onChange={(e) => setGoal(e.target.value)} />
                <Button size="small" disabled={act.isPending || !goal.trim()}
                  onClick={() => { act.mutate(() => api.addJobGoal(id, goal)); setGoal('') }}>Add</Button>
              </Stack>}
            </Box>

            {may && live && task && <Stack direction="row" spacing={1}>
              <TextField size="small" fullWidth label="Steer: a note for its next turn" value={note}
                onChange={(e) => setNote(e.target.value)} />
              <Button size="small" disabled={act.isPending || !note.trim()}
                onClick={() => { act.mutate(() => api.steerJob(id, note)); setNote('') }}>Send</Button>
            </Stack>}
            {j.steer && <Typography sx={LINE}>Not yet read: {j.steer}</Typography>}
            {j.result && <Box>
              <Typography variant="subtitle2">Result</Typography>
              <Typography sx={LINE}>
                {typeof j.result.report === 'string' ? j.result.report : JSON.stringify(j.result, null, 2)}
              </Typography>
            </Box>}
          </>}
        </Stack>
      </DialogContent>
      <DialogActions>
        {j?.mission_id != null && j.type === 'mission' && (
          <Button onClick={() => { onClose(); onOpenTask(j.mission_id as number) }}>Open task</Button>
        )}
        {may && live && task && (j.paused_by
          ? <Button disabled={act.isPending}
              onClick={() => act.mutate(() => api.jobAction(id, 'resume'))}>Resume</Button>
          : <Button disabled={act.isPending}
              onClick={() => act.mutate(() => api.jobAction(id, 'pause'))}>Pause</Button>)}
        {may && live && <Button color="error" disabled={act.isPending}
          onClick={() => act.mutate(() => api.jobAction(id, 'cancel'))}>Cancel job</Button>}
        {may && (j.status === 'failed' || j.status === 'cancelled')
          && (task || j.type === 'triage') && (
          <Button disabled={act.isPending}
            onClick={() => act.mutate(() => api.jobAction(id, 'retry'))}>Retry</Button>
        )}
        <Button onClick={onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  )
}
