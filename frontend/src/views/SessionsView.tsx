import { useMemo } from 'react'
import { Alert, Box, Button, Chip, Link, Stack, Typography } from '@mui/material'
import BackIcon from '@mui/icons-material/ArrowBack'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { api, ApiError, type AgenticSession } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import { push, useRouteId } from '../lib/route'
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

/** What became of the host of a session that ended before it did much. */
function outcome(s: AgenticSession): string {
  if (!s.incomplete) return ''
  if (s.next_session) return `Not counted as tested; session ${s.next_session} followed it.`
  if (s.retry_of && s.status !== 'stopped') {
    return 'Not counted as tested. This was the second try, so there is no other until a new '
      + 'port scan or until somebody starts one.'
  }
  return s.status === 'stopped'
    ? 'Not counted as tested; a new session opens once agentic testing can run here again.'
    : 'Not counted as tested; the standing order tries it once more.'
}

const asleep = (s: AgenticSession) => (s.status === 'waiting' && s.reason
  && !s.reason.startsWith('queued: ') ? `Sleeping: ${s.reason}` : s.reason)

const why = (s: AgenticSession) => [asleep(s)?.replace(/\.$/, ''), outcome(s)]
  .filter(Boolean).join('. ')

/** Agentic testing sessions: the agent working one host through a Ghost. */
export function SessionsView({ project }: { project: string | null }) {
  const [open, setOpen] = useRouteId('agenticSession')
  const sessions = useQuery({
    queryKey: ['agentic-sessions', project],
    queryFn: () => api.agenticSessions(project),
    refetchInterval: (q) => (q.state.data?.some((s) => s.open) ? 5000 : 30000),
  })
  const rows = useMemo(() => sessions.data ?? [], [sessions.data])

  const columns = useMemo<ColumnDef<AgenticSession>[]>(() => [
    { field: 'status', headerName: 'Status', width: 140,
      renderCell: ({ row: s }) => <Status status={s.status} /> },
    { field: 'project_code', headerName: 'Project', width: 100 },
    { field: 'target', headerName: 'Target', width: 220,
      renderCell: ({ row: s }) => (
        <Link component="button" underline="hover" sx={{ color: 'inherit', font: 'inherit' }}
          onClick={() => setOpen(s.id)}>
          {scopeLabel(s)}
        </Link>
      ) },
    { field: 'reason', headerName: 'Why it is where it is', flex: 1, minWidth: 240,
      renderCell: ({ row: s }) => (
        <Box component="span" title={why(s)} sx={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
          {why(s)}
        </Box>
      ) },
    { field: 'start_decided_by', headerName: 'Approved by', width: 170,
      renderCell: ({ row: s }) => approvedBy(s) },
    { field: 'approvals_waiting', headerName: 'Waiting', width: 90, type: 'number' },
    { field: 'findings', headerName: 'Findings', width: 90, type: 'number' },
    { field: 'turns_used', headerName: 'Turns', width: 80, type: 'number',
      renderCell: ({ row: s }) => `${s.turns_used}/${s.max_turns}` },
    { field: 'created_at', headerName: 'Opened', width: 170,
      renderCell: ({ row: s }) => when(s.created_at) },
  ], [setOpen])

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {open !== null
        ? <Detail key={open} named={project} id={open} onBack={() => setOpen(null)} />
        : <DataTable rows={rows} columns={columns as ColumnDef[]} tableId="agentic-sessions"
            loading={sessions.isLoading} error={sessions.error}
            initialSort={{ field: 'created_at', sort: 'desc' }}
            onRowClick={(s: AgenticSession) => setOpen(s.id)}
            note={rows.length ? undefined
              : 'No sessions yet. The agentic testing standing order opens one for each '
                + 'target whose scans have finished.'} />}
    </Box>
  )
}

/** `named` is the project in the URL. On the all-projects page there is none,
 *  and the session says which one it is on. */
function Detail({ named, id, onBack }: { named: string | null; id: number; onBack: () => void }) {
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  const detail = useQuery({
    queryKey: ['agentic-sessions', named, id],
    queryFn: () => api.agenticSession(named, id),
    refetchInterval: (q) => (q.state.data?.open ? 5000 : 30000),
  })
  const s = detail.data
  const project = named ?? s?.project_code ?? ''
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
  const missing = detail.error instanceof ApiError && detail.error.status === 404
  const failed = missing ? null : detail.error ?? stop.error ?? thread.error

  return (
    <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto', px: 0.5 }}>
      <Stack spacing={2} sx={{ pb: 3 }}>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
          <Button size="small" startIcon={<BackIcon />} onClick={onBack}>All sessions</Button>
          {s && <Status status={s.status} />}
          <Typography sx={{ fontSize: 12, color: neon.muted, flex: 1 }}>{s && why(s)}</Typography>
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
        {missing && (
          <Alert severity="warning">
            There is no session {id}{named ? ` on ${named}` : ''}, or you may not see it.
          </Alert>
        )}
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
            {s.retry_of ? ` · second try, after session ${s.retry_of}` : ''}
          </Typography>
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            Opened {when(s.created_at)}
            {s.started_at ? ` · got its place ${when(s.started_at)}` : ''}
            {s.last_turn_at ? ` · last finished turn began ${when(s.last_turn_at)}` : ' · no turn finished'}
            {s.blocked_since ? ` · blocked since ${when(s.blocked_since)}` : ''}
            {s.finished_at ? ` · ended ${when(s.finished_at)}` : ''}
          </Typography>
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            Tokens count input read fresh, output, and a tenth of cached input.{' '}
            {s.tokens_total.toLocaleString()} went through in all,{' '}
            {s.tokens_cached ? `${s.tokens_cached.toLocaleString()} of them cached`
              : 'none reported as cached'}.
          </Typography>
          {s.last_error && (
            <Alert severity={s.errors ? 'error' : 'info'}>
              Last error, {when(s.last_error_at)}: {s.last_error}
              {s.errors ? ` (${s.errors} in a row)` : ' (turns have worked since)'}
            </Alert>
          )}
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
          {s.journal.length > 0 && <Box component="details">
            <Box component="summary" sx={{ cursor: 'pointer', fontSize: 14 }}>
              What it was doing, and when ({s.journal.length})
            </Box>
            {s.journal.map((j, i) => (
              <Typography key={i} sx={{ ...LINE, fontSize: 12 }}>
                {when(j.at)} — {j.status}{j.reason ? `: ${j.reason}` : ''}
              </Typography>
            ))}
          </Box>}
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
