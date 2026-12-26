import { useEffect, useMemo, useState } from 'react'
import { Alert, Box, Button, Chip, Link, Stack, Typography } from '@mui/material'
import BackIcon from '@mui/icons-material/ArrowBack'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { api, type AgenticSession } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import { push, useRouteParam } from '../lib/route'
import { neon } from '../theme'

/** The scoped-target label an agentic session reads as: just the host for
 *  a host-wide one, host and port for one confined to a service. */
function scopeLabel(s: AgenticSession): string {
  const host = s.target ?? '(removed)'
  return s.service_port
    ? `${host}:${s.service_port}/${s.service_protocol ?? 'tcp'}`
    : host
}

const COLOR: Record<string, string> = {
  proposed: neon.yellow, queued: neon.muted, running: neon.cyan, waiting: neon.purple,
  paused: neon.yellow, done: neon.green, failed: neon.pink, denied: neon.pink,
  exhausted: neon.muted, stopped: neon.muted,
}
const when = (v: string | null) => (v ? new Date(v).toLocaleString() : '')
const LINE = { fontSize: 12.5, whiteSpace: 'pre-wrap', wordBreak: 'break-word' } as const

function Status({ status }: { status: string }) {
  const color = COLOR[status] ?? neon.muted
  return <Chip size="small" variant="outlined" label={status === 'proposed' ? 'needs approval' : status}
    sx={{ color, borderColor: color }} />
}

/** Who or what let it start. */
function approvedBy(s: AgenticSession): string {
  if (s.start_decided_by === 'auto') return `automatically (${s.start_decided_by_user ?? '?'})`
  if (s.start_decided_by === 'human') return s.start_decided_by_user ?? 'a person'
  return s.start_decided_by ?? ''
}

/** Agentic testing sessions: the agent working one host through a Ghost. */
export function SessionsView({ project }: { project: string | null }) {
  const [open, setOpen] = useState<{ project: string; id: number } | null>(null)
  const sessions = useQuery({
    queryKey: ['agentic-sessions', project],
    queryFn: () => api.agenticSessions(project),
    refetchInterval: (q) => (q.state.data?.some((s) => s.open) ? 5000 : 30000),
  })
  const rows = useMemo(() => sessions.data ?? [], [sessions.data])

  // `?agenticSession=<id>` is how the launch icon on Targets and Services
  // hands off here: it just started (or found) a session and wants THIS
  // one open, not the list. Resolved against the live rows rather than
  // trusted outright, so a stale or foreign id simply opens nothing.
  const wanted = useRouteParam('agenticSession')
  useEffect(() => {
    if (!wanted) return
    const row = rows.find((r) => String(r.id) === wanted)
    if (row) setOpen({ project: row.project_code, id: row.id })
  }, [wanted, rows])

  const columns = useMemo<ColumnDef<AgenticSession>[]>(() => [
    { field: 'status', headerName: 'Status', width: 140,
      renderCell: ({ row: s }) => <Status status={s.status} /> },
    { field: 'project_code', headerName: 'Project', width: 100 },
    { field: 'target', headerName: 'Target', width: 220,
      renderCell: ({ row: s }) => (
        <Link component="button" underline="hover" sx={{ color: 'inherit', font: 'inherit' }}
          onClick={() => setOpen({ project: s.project_code, id: s.id })}>
          {scopeLabel(s)}
        </Link>
      ) },
    { field: 'reason', headerName: 'Why it is where it is', flex: 1, minWidth: 240 },
    { field: 'start_decided_by', headerName: 'Approved by', width: 170,
      renderCell: ({ row: s }) => approvedBy(s) },
    { field: 'approvals_waiting', headerName: 'Waiting', width: 90, type: 'number' },
    { field: 'findings', headerName: 'Findings', width: 90, type: 'number' },
    { field: 'turns_used', headerName: 'Turns', width: 80, type: 'number',
      renderCell: ({ row: s }) => `${s.turns_used}/${s.max_turns}` },
    { field: 'created_at', headerName: 'Opened', width: 170,
      renderCell: ({ row: s }) => when(s.created_at) },
  ], [])

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {open
        ? <Detail key={open.id} project={open.project} id={open.id} onBack={() => setOpen(null)} />
        : <DataTable rows={rows} columns={columns as ColumnDef[]} tableId="agentic-sessions"
            loading={sessions.isLoading} error={sessions.error}
            initialSort={{ field: 'created_at', sort: 'desc' }}
            onRowClick={(s: AgenticSession) => setOpen({ project: s.project_code, id: s.id })}
            note={rows.length ? undefined
              : 'No sessions yet. The agentic testing standing order opens one for each '
                + 'target whose scans have finished.'} />}
    </Box>
  )
}

function Detail({ project, id, onBack }: { project: string; id: number; onBack: () => void }) {
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  const detail = useQuery({
    queryKey: ['agentic-sessions', project, id],
    queryFn: () => api.agenticSession(project, id),
    refetchInterval: (q) => (q.state.data?.open ? 5000 : 30000),
  })
  const s = detail.data
  const thread = useQuery({
    queryKey: ['agent-session', project, s?.thread, 'agentic', s?.turns_used],
    queryFn: () => api.agentSession(project, s?.thread),
    enabled: !!s,
    refetchInterval: 30000,
    placeholderData: (before) => before,
  })
  const stop = useMutation({
    mutationFn: () => api.stopAgenticSession(project, id),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['agentic-sessions'] })
      void qc.invalidateQueries({ queryKey: ['approvals'] })
    },
  })
  const failed = detail.error ?? stop.error ?? thread.error

  return (
    <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto', px: 0.5 }}>
      <Stack spacing={2} sx={{ pb: 3 }}>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
          <Button size="small" startIcon={<BackIcon />} onClick={onBack}>All sessions</Button>
          {s && <Status status={s.status} />}
          <Typography sx={{ fontSize: 12, color: neon.muted, flex: 1 }}>{s?.reason}</Typography>
          {s && s.approvals_waiting > 0 && (
            <Button size="small" variant="outlined" color="warning"
              onClick={() => push({ view: 'approvals', project: null })}>
              {s.approvals_waiting} waiting for approval
            </Button>
          )}
          {s?.open && canWrite(project) && (
            <Button size="small" color="error" variant="outlined" disabled={stop.isPending}
              onClick={() => stop.mutate()}>Stop</Button>
          )}
        </Stack>
        {failed && <Alert severity="error">{failed.message}</Alert>}
        {s && <>
          <Typography variant="subtitle1">
            {s.project_code} · {s.target && (
              <Link component="button" underline="hover"
                onClick={() => push({ view: 'targets', project, host: s.target! })}>
                {scopeLabel(s)}
              </Link>
            )}
          </Typography>
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            {s.turns_used}/{s.max_turns} turns · {s.tokens_used.toLocaleString()} of{' '}
            {s.max_tokens.toLocaleString()} tokens · {s.ghost_tasks} Ghost tasks · {s.findings} findings
            {' · '}opened {when(s.created_at)}{s.finished_at ? ` · finished ${when(s.finished_at)}` : ''}
          </Typography>
          {s.report && <Box>
            <Typography variant="subtitle2">Report</Typography>
            <Typography sx={LINE}>{s.report}</Typography>
          </Box>}
          <Box>
            <Typography variant="subtitle2" sx={{ mb: 0.5 }}>Approvals</Typography>
            {s.decisions.map((d) => (
              <Typography key={d.id} sx={LINE}>
                {d.status}
                {d.decided_by === 'auto' ? ` automatically (${d.decided_by_user ?? '?'})`
                  : d.decided_by ? ` by ${d.decided_by_user ?? d.decided_by}` : ''}
                {d.decided_at ? ` at ${when(d.decided_at)}` : ''} — {d.subject}
              </Typography>
            ))}
          </Box>
          <Box>
            <Typography variant="subtitle2" sx={{ mb: 0.5 }}>Activity, newest first</Typography>
            {!thread.data?.turns.length && (
              <Typography sx={{ fontSize: 12.5, color: neon.muted }}>No turn has finished yet.</Typography>
            )}
            <Stack spacing={1}>
              {[...(thread.data?.turns ?? [])].reverse().map((t) => (
                <Box key={t.id} sx={{ pl: 1.5, borderLeft: `2px solid ${neon.muted}` }}>
                  <Typography sx={{ fontSize: 11, color: neon.muted }}>
                    {t.role === 'user' ? 'Told to the agent' : 'Agent'} · {when(t.at)}
                  </Typography>
                  {t.steps.filter((x) => x.tool).map((x, i) => (
                    <Box component="details" key={i} sx={{ fontSize: 12 }}>
                      <Box component="summary" sx={{ cursor: 'pointer', color: neon.purple }}>{x.tool}</Box>
                      <Typography sx={{ ...LINE, fontSize: 11.5, color: neon.muted,
                                        maxHeight: 160, overflow: 'auto' }}>
                        {JSON.stringify(x.args)}{x.result ? `\n${x.result}` : ''}
                      </Typography>
                    </Box>
                  ))}
                  <Typography sx={LINE}>{t.text}</Typography>
                </Box>
              ))}
            </Stack>
          </Box>
        </>}
      </Stack>
    </Box>
  )
}
