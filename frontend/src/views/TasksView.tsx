import { useMemo, useState, type ReactNode } from 'react'
import { Alert, Box, Button, Chip, Link, Stack, Typography, alpha } from '@mui/material'
import BackIcon from '@mui/icons-material/ArrowBack'
import RocketIcon from '@mui/icons-material/RocketLaunch'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { MISSION_COLOR, NewMissionDialog } from '../components/NewMissionDialog'
import { api, type AgentTurn, type Mission } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import { push, useRouteId } from '../lib/route'
import { neon } from '../theme'

const message = (e: unknown) => (e instanceof Error ? e.message : String(e))
const when = (v: string | null) => (v ? new Date(v).toLocaleString() : '—')

/** How long it has run, or ran. `now` is when the data was last fetched, so a
 *  poll that brings nothing new still moves the clock. */
function runtime(m: Mission, now: number): number {
  const end = m.finished_at ? Date.parse(m.finished_at) : now
  return Math.max(0, Math.round((end - Date.parse(m.created_at)) / 1000))
}

function duration(s: number): string {
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  return m < 60 ? `${m}m ${s % 60}s` : `${Math.floor(m / 60)}h ${m % 60}m`
}

function Status({ status }: { status: Mission['status'] }) {
  return <Chip size="small" variant="outlined" label={status}
    sx={{ color: MISSION_COLOR[status], borderColor: MISSION_COLOR[status] }} />
}

/** The project's missions: what each was asked, how it is going, what came
 *  of it. A mission is the only kind of agent task there is. */
export function TasksView({ project }: { project: string | null }) {
  const { canWrite } = useAuth()
  const [open, setOpen] = useRouteId('aitask')
  const [creating, setCreating] = useState(false)
  const missions = useQuery({
    queryKey: ['agent-missions', project, 'all'],
    queryFn: () => api.missions(project as string, 100),
    enabled: !!project,
    refetchInterval: (q) => (q.state.data?.some((m) => m.active) ? 5000 : 30000),
  })
  const { data, dataUpdatedAt } = missions
  const rows = useMemo(() => (data ?? []).map((m) => ({
    ...m, runtime: runtime(m, dataUpdatedAt),
  })), [data, dataUpdatedAt])
  const columns = useMemo<ColumnDef<Mission & { runtime: number }>[]>(() => [
    { field: 'status', headerName: 'Status', width: 120,
      renderCell: ({ row: m }) => <Status status={m.status} /> },
    { field: 'goal', headerName: 'Goal', flex: 2, minWidth: 260,
      // A button, so a keyboard reaches what the row click does.
      renderCell: ({ row: m }) => (
        <Link component="button" underline="hover" onClick={() => setOpen(m.id)}
          sx={{ maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis',
                whiteSpace: 'nowrap', textAlign: 'left', color: 'inherit',
                font: 'inherit' }}>
          {m.goal}
        </Link>
      ) },
    { field: 'scanned', headerName: 'Targets scanned', width: 140, type: 'number' },
    { field: 'findings', headerName: 'Findings', width: 100, type: 'number' },
    { field: 'runtime', headerName: 'Runtime', width: 110, type: 'number',
      renderCell: ({ row: m }) => duration(m.runtime) },
    { field: 'turns_used', headerName: 'Turns', width: 90, type: 'number',
      renderCell: ({ row: m }) => `${m.turns_used}/${m.max_turns}` },
    { field: 'owner', headerName: 'Started by', width: 120 },
    { field: 'created_at', headerName: 'Started', width: 170,
      renderCell: ({ row: m }) => when(m.created_at) },
  ], [setOpen])

  if (!project) {
    return <Box sx={{ flex: 1 }}><Alert severity="info">Choose a project to see its tasks.</Alert></Box>
  }
  const live = missions.data?.some((m) => m.active)
  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {open !== null
        ? <Detail key={open} project={project} id={open} canWrite={canWrite(project)}
            onBack={() => setOpen(null)} />
        : <DataTable rows={rows} columns={columns as ColumnDef[]} tableId="agent-tasks"
            project={project} loading={missions.isLoading} error={missions.error}
            initialSort={{ field: 'created_at', sort: 'desc' }}
            onRowClick={(m: Mission) => setOpen(m.id)}
            note={live ? 'One task runs at a time on a project.' : undefined}
            extraActions={canWrite(project) && (
              <Button size="small" startIcon={<RocketIcon />} variant="outlined"
                disabled={live || missions.isLoading} onClick={() => setCreating(true)}>
                New task
              </Button>
            )} />}
      {creating && <NewMissionDialog project={project} title="New task" onClose={() => setCreating(false)}
        onStarted={(m) => { setCreating(false); setOpen(m.id) }} />}
    </Box>
  )
}

function Stat({ label, value }: { label: string; value: ReactNode }) {
  return <Box sx={{ px: 1.5, py: 0.5, borderLeft: `2px solid ${alpha(neon.muted, 0.35)}`, minWidth: 100 }}>
    <Typography sx={{ fontSize: 16, fontWeight: 700 }}>{value}</Typography>
    <Typography sx={{ fontSize: 11.5, color: neon.muted }}>{label}</Typography>
  </Box>
}

function Section({ title, empty, children }: { title: string; empty?: string; children?: ReactNode }) {
  return <Box>
    <Typography variant="subtitle2" sx={{ mb: 0.5 }}>{title}</Typography>
    {empty ? <Typography sx={{ fontSize: 12.5, color: neon.muted }}>{empty}</Typography> : children}
  </Box>
}

const LINE = { fontSize: 12.5, whiteSpace: 'pre-wrap', wordBreak: 'break-word' } as const

function Turn({ turn }: { turn: AgentTurn }) {
  return <Box sx={{ pl: 1.5, borderLeft: `2px solid ${alpha(turn.role === 'user' ? neon.muted : neon.cyan, 0.4)}` }}>
    <Typography sx={{ fontSize: 11, color: neon.muted }}>
      {turn.role === 'user' ? 'Told to the agent' : 'Agent'} · {when(turn.at)}
    </Typography>
    {turn.steps.filter((s) => s.tool).map((s, i) => (
      <Box component="details" key={i} sx={{ fontSize: 12 }}>
        <Box component="summary" sx={{ cursor: 'pointer', color: neon.purple }}>{s.tool}</Box>
        <Typography sx={{ ...LINE, fontSize: 11.5, color: neon.muted, maxHeight: 160, overflow: 'auto' }}>
          {JSON.stringify(s.args)}{s.result ? `\n${s.result}` : ''}
        </Typography>
      </Box>
    ))}
    <Typography sx={LINE}>{turn.text}</Typography>
  </Box>
}

function Detail({ project, id, canWrite, onBack }: {
  project: string; id: number; canWrite: boolean; onBack: () => void
}) {
  const qc = useQueryClient()
  const mission = useQuery({
    queryKey: ['agent-missions', project, id],
    queryFn: () => api.mission(project, id),
    refetchInterval: (q) => (q.state.data?.active || q.state.data?.writing ? 5000 : 30000),
  })
  const m = mission.data
  const fetched = mission.dataUpdatedAt
  const thread = useQuery({
    // Under the chat's own prefix, so a message sent there refreshes this.
    queryKey: ['agent-session', project, m?.thread, 'task', m?.last_turn_at],
    refetchInterval: 30000,
    queryFn: () => api.agentSession(project, m?.thread),
    enabled: !!m,
    placeholderData: (before) => before,
  })
  const stop = useMutation({
    mutationFn: () => api.stopMission(project, id),
    onSettled: () => void qc.invalidateQueries({ queryKey: ['agent-missions', project] }),
  })
  const failed = mission.error ?? stop.error ?? thread.error

  return (
    <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto', px: 0.5 }}>
      <Stack spacing={2} sx={{ pb: 3 }}>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
          <Button size="small" startIcon={<BackIcon />} onClick={onBack}>All tasks</Button>
          {m && <Status status={m.status} />}
          <Typography sx={{ fontSize: 12, color: neon.muted, flex: 1 }}>{m?.reason}</Typography>
          {m?.active && canWrite && (
            <Button size="small" color="error" variant="outlined" disabled={stop.isPending}
              onClick={() => stop.mutate()}>Stop</Button>
          )}
        </Stack>
        {failed && <Alert severity="error">{message(failed)}</Alert>}
        {m && <>
          <Typography sx={{ whiteSpace: 'pre-wrap' }}>{m.goal}</Typography>
          <Stack direction="row" spacing={2} useFlexGap sx={{ flexWrap: 'wrap' }}>
            <Stat label="Runtime" value={duration(runtime(m, fetched))} />
            <Stat label="Turns" value={`${m.turns_used}/${m.max_turns}`} />
            <Stat label="Tokens" value={m.max_tokens
              ? `${m.tokens_used.toLocaleString()} of ${m.max_tokens.toLocaleString()}`
              : m.tokens_used.toLocaleString()} />
            <Stat label="Targets scanned" value={m.scanned} />
            <Stat label="Findings" value={m.findings} />
            <Stat label="Waiting on tasks" value={m.waiting_on} />
            <Stat label="Started by" value={m.owner ?? '—'} />
            <Stat label={m.finished_at ? 'Finished' : 'Deadline'} value={when(m.finished_at ?? m.deadline)} />
          </Stack>
          {m.report && <Section title="Report"><Typography sx={LINE}>{m.report}</Typography></Section>}

          <Section title="Findings" empty={m.finding_list.length ? undefined : 'None filed.'}>
            {m.finding_list.map((f) => (
              <Stack key={f.id} direction="row" spacing={1} sx={{ alignItems: 'center', mb: 0.3 }}>
                <Chip size="small" variant="outlined" label={f.severity} />
                <Button size="small" onClick={() => push({ view: 'targets', project, host: f.host })}>{f.host}</Button>
                <Typography sx={LINE}>{f.title}</Typography>
              </Stack>
            ))}
          </Section>

          {m.found_hosts.length > 0 && <Section title="Hosts it added">
            <Typography sx={LINE}>{m.found_hosts.join(', ')}</Typography>
          </Section>}

          <Section title="Ghost tasks" empty={m.tasks.length ? undefined : 'None queued.'}>
            {m.tasks.map((t) => (
              <Typography key={t.id} sx={LINE}>
                #{t.id} {t.kind} · {t.status} · {t.targets.join(', ') || 'no target named'}
              </Typography>
            ))}
          </Section>

          <Section title="Activity, newest first"
            empty={thread.data?.turns.length ? undefined : 'No turn has finished yet.'}>
            <Stack spacing={1}>
              {[...(thread.data?.turns ?? [])].reverse().map((t) => <Turn key={t.id} turn={t} />)}
            </Stack>
          </Section>
        </>}
      </Stack>
    </Box>
  )
}
