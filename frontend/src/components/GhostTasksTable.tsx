import { allPages } from '../lib/tableExport'
import { useEffect, useMemo, useState } from 'react'
import { Box, Button, Chip, Dialog, DialogContent, DialogTitle, IconButton, Tooltip, alpha , Stack } from '@mui/material'
import ReplayIcon from '@mui/icons-material/ReplayOutlined'
import MoreVertIcon from '@mui/icons-material/MoreVertOutlined'
import StopIcon from '@mui/icons-material/StopCircleOutlined'
import type { ColumnDef } from '../lib/columns'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, TASK_PRIORITY_DISPLAY, type ShownPriority, type GhostTaskRow, type GhostTaskDetail,
} from '../lib/api'
import { PriorityChip, TaskQueueMenu, type MenuAnchor } from './TaskQueueMenu'
import { useAuth } from '../lib/auth'
import { DataTable } from './DataTable'
import { CancelTaskDialog, type CancelTarget } from './CancelTaskDialog'
import { neon, themed } from '../theme'

/**
 * Every task on the engagement, under the fleet it runs on.
 *
 * The agents table answers "what have I got"; this answers "what is
 * happening", which is the question with a queue in it. It shows
 * pooled work too — tasks no agent owns yet — which the per-agent
 * view by definition cannot.
 *
 * Sorted by default in the order work will go out: waiting tasks
 * first, by `queue_order` -- the server's reading of the dispatcher's
 * own ranking, band then hand placement then fairness -- and everything
 * else behind them newest first. Right-click a waiting row to move it
 * or change its priority; the same menu is behind the ⋮ button, and on
 * a running row it is where a task is terminated. Click a running row
 * to watch it, and stop it from there too.
 */

const STATE_COLOR: Record<string, string> = themed(() => ({
  'complete': neon.green,
  'in progress': neon.cyan,
  'cancelling': neon.orange,
  'awaiting': neon.yellow,
  'not tested': neon.orange,
  'failed': neon.red,
  'cancelled': neon.muted,
}))

/** States a task is still on a ghost in: the clock ticks for both. */
const LIVE = new Set(['in progress', 'cancelling'])

/**
 * A ticking clock, but only while something is actually running.
 *
 * A table that re-renders every second forever is a laptop fan on a
 * page nobody is looking at. `live` is false when nothing is in
 * progress, and then this costs one render and no timer at all.
 */
function useNow(live: boolean): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!live) return
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [live])
  return now
}

/** "3m 07s", "1h 04m", "12s". */
export function elapsed(ms: number): string {
  if (ms < 0) ms = 0
  const s = Math.floor(ms / 1000)
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const sec = s % 60
  if (h) return `${h}h ${String(m).padStart(2, '0')}m`
  if (m) return `${m}m ${String(sec).padStart(2, '0')}s`
  return `${sec}s`
}

/** The long form, for the tooltip. Said in full words because the
 *  compact form is for scanning and this is for reading. */
export function elapsedLong(ms: number): string {
  if (ms < 0) ms = 0
  const s = Math.floor(ms / 1000)
  const parts: string[] = []
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const sec = s % 60
  if (h) parts.push(`${h} hr${h === 1 ? '' : 's'}`)
  if (m) parts.push(`${m} min${m === 1 ? '' : 's'}`)
  parts.push(`${sec} sec${sec === 1 ? '' : 's'}`)
  return parts.join(', ')
}

function when(v: unknown): string {
  if (!v) return ''
  const d = new Date(String(v))
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleString()
}

/** Just the clock part, since every row is from the same engagement
 *  and the date is the same noise on all of them. The full stamp is
 *  in the tooltip. */
function clock(v: unknown): string {
  if (!v) return ''
  const d = new Date(String(v))
  if (Number.isNaN(d.getTime())) return ''
  return d.toLocaleTimeString()
}

function Stamp({ value }: { value: unknown }) {
  if (!value) return <Box component="span" sx={{ color: alpha(neon.muted, 0.35) }}>—</Box>
  return (
    <Tooltip title={when(value)}>
      <Box component="span" sx={{ color: neon.muted, fontSize: 11.5 }}>
        {clock(value)}
      </Box>
    </Tooltip>
  )
}

/** The ⋮ button: the same menu a right-click opens, for anyone who
 *  does not think to right-click a table. */
function TaskActions({ onOpen }: { onOpen: (el: HTMLElement) => void }) {
  return (
    <Tooltip title="Queue actions (or right-click the row)">
      <IconButton size="small"
        onClick={(e) => { e.stopPropagation(); onOpen(e.currentTarget) }}
        sx={{ color: neon.muted, '&:hover': { color: neon.green } }}>
        <MoreVertIcon fontSize="small" />
      </IconButton>
    </Tooltip>
  )
}

/** Waiting tasks in dispatch order, and everything without a place in
 *  the queue (running, finished) after them. The generic comparator
 *  sorts nulls FIRST, which would bury the queue under the history.
 *  Reversed for `desc`, like every comparator, so that puts them first. */
function queueComparator(a: unknown, b: unknown): number {
  const x = a == null ? Infinity : Number(a)
  const y = b == null ? Infinity : Number(b)
  return x === y ? 0 : x < y ? -1 : 1
}

/** The modal that opens when a task row is clicked. Shows the tool's
 *  raw output and offers to re-run the importer over it; on a running
 *  task, offers to terminate it, and follows it until it stops. */
export function TaskDetailModal({ project, taskId, onClose }: {
  project: string; taskId: number | null; onClose: () => void
}) {
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  const [confirm, setConfirm] = useState<CancelTarget | null>(null)

  const detail = useQuery({
    queryKey: ['ghost-task-detail', project, taskId],
    queryFn: () => api.ghostTaskDetail(project, taskId!),
    enabled: taskId !== null,
    // Followed while it is still on a ghost, so "cancelling…" turns into
    // "cancelled" (and the partial output appears) without a reopen.
    refetchInterval: (q) => (LIVE.has(String(q.state.data?.state ?? '')) ? 3000 : false),
  })

  const reimport = useMutation({
    mutationFn: () => {
      // The agent id is needed for the route; the detail has it.
      const d = detail.data
      if (!d) throw new Error('no detail')
      return api.reimportGhostTask(project, d.agent_id!, d.id)
    },
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['ghost-task-detail', project, taskId] })
      await qc.invalidateQueries({ queryKey: ['ghost-tasks', project] })
      await qc.invalidateQueries({ queryKey: ['targets', project] })
      await qc.invalidateQueries({ queryKey: ['services', project] })
    },
  })

  const d = detail.data as GhostTaskDetail | undefined
  const output = d?.output ?? ''
  const imp = d?.import_result ?? null

  return (
    <Dialog open={taskId !== null} onClose={onClose} maxWidth="lg" fullWidth>
      <DialogTitle sx={{ color: neon.text, fontSize: 15 }}>
        Task #{taskId} — {d?.kind ?? ''} on {d?.subject ?? ''}
        {d && (
          <Box component="span" sx={{ ml: 1.5, fontSize: 12, fontWeight: 600,
                                      color: STATE_COLOR[d.state] ?? neon.muted }}>
            {d.state === 'cancelling' ? 'cancelling…' : d.state}
          </Box>
        )}
      </DialogTitle>
      <DialogContent dividers>
        {/* A running task: what it is, and the way to stop it. */}
        {d && LIVE.has(d.state) && (
          <Box sx={{ mb: 2, display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <Box sx={{ color: neon.muted, fontSize: 12, flex: 1 }}>
              {d.state === 'cancelling'
                ? `Asked to stop${d.agent_name ? ` on ${d.agent_name}` : ''}. `
                  + 'It reads cancelled once the ghost reports it stopped; '
                  + 'whatever it had found is kept here, not imported.'
                : `Running${d.agent_name ? ` on ${d.agent_name}` : ''}. `
                  + 'Its output arrives when it finishes.'}
            </Box>
            {canWrite(project) && d.state === 'in progress' && (
              <Button variant="outlined" size="small" startIcon={<StopIcon />}
                onClick={() => setConfirm({ id: d.id, kind: d.kind, subject: d.subject,
                                            running: true, agent: d.agent_name })}
                sx={{ color: neon.red, borderColor: alpha(neon.red, 0.4),
                      '&:hover': { borderColor: neon.red } }}>
                Terminate
              </Button>
            )}
          </Box>
        )}
        {/* The tool's actual output. Monospace, scrollable, because a
            masscan over a /16 is several megabytes of JSON. */}
        <Box sx={{ mb: 2 }}>
          <Box component="div" sx={{ color: neon.muted, fontSize: 11, mb: 0.5, textTransform: 'uppercase', letterSpacing: '0.08em' }}>
            Output
          </Box>
          {detail.isLoading && <Box sx={{ color: alpha(neon.muted, 0.5), fontSize: 12 }}>Loading…</Box>}
          {!detail.isLoading && !output && (
            <Box sx={{ color: alpha(neon.muted, 0.4), fontSize: 12, fontStyle: 'italic' }}>
              No output stored on this task.
            </Box>
          )}
          {output && (
            <Box component="pre" sx={{
              m: 0, p: 1.5, bgcolor: '#0a0e14', border: `1px solid ${alpha(neon.muted, 0.2)}`,
              borderRadius: 1, fontFamily: "'Share Tech Mono', monospace", fontSize: 11,
              color: neon.text, maxHeight: 380, overflow: 'auto', whiteSpace: 'pre-wrap',
              wordBreak: 'break-word',
            }}>
              {output}
            </Box>
          )}
        </Box>

        {/* What the importer made of it. */}
        <Box sx={{ mb: 2 }}>
          <Box component="div" sx={{ color: neon.muted, fontSize: 11, mb: 0.5, textTransform: 'uppercase', letterSpacing: '0.08em' }}>
            Import result
          </Box>
          {!imp && (
            <Box sx={{ color: alpha(neon.muted, 0.4), fontSize: 12, fontStyle: 'italic' }}>
              Not imported yet.
            </Box>
          )}
          {imp && 'error' in imp && (
            <Box sx={{ color: neon.red, fontSize: 12 }}>{(imp as { error: string }).error}</Box>
          )}
          {imp && !('error' in imp) && (
            <Box component="div" sx={{ fontFamily: "'Share Tech Mono', monospace", fontSize: 11.5, color: neon.text }}>
              <Box>hosts seen: {(imp as any).hosts_seen}</Box>
              <Box>targets: +{(imp as any).targets_created} created, {(imp as any).targets_updated} updated</Box>
              <Box>services: +{(imp as any).services_created} created, {(imp as any).services_updated} updated</Box>
              {(imp as any).needs_decision && (
                <Box sx={{ color: neon.yellow }}>needs decision — {(imp as any).unknown_hosts?.length ?? 0} unknown host(s)</Box>
              )}
            </Box>
          )}
        </Box>

        {/* Reimport button. Only when the task has importable output and
            the operator can write to the project. */}
        {canWrite(project) && d?.import_as && !LIVE.has(d.state) && (
          <Button
            variant="outlined"
            size="small"
            startIcon={<ReplayIcon />}
            onClick={() => reimport.mutate()}
            disabled={reimport.isPending || !d?.has_output}
            sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.4), '&:hover': { borderColor: neon.cyan } }}
          >
            {reimport.isPending ? 'Importing…'
              : d.state === 'cancelled' ? 'Import partial output' : 'Re-import'}
          </Button>
        )}
        {reimport.isError && (
          <Box sx={{ color: neon.red, fontSize: 12, mt: 1 }}>
            {(reimport.error as Error).message}
          </Box>
        )}
      </DialogContent>
      <CancelTaskDialog project={project} task={confirm}
        onClose={() => setConfirm(null)} />
    </Dialog>
  )
}

export function GhostTasksTable({ project }: { project: string }) {
  const { canWrite } = useAuth()
  const [selectedTask, setSelectedTask] = useState<number | null>(null)
  const [menu, setMenu] = useState<{ row: GhostTaskRow; anchor: MenuAnchor } | null>(null)

  // Which state is being looked at; null is a slice of every one. The server
  // picks the rows: a queue of thousands would otherwise fill the whole answer
  // and nothing finished would ever appear.
  const [state, setState] = useState<string | null>(null)
  const counts = useQuery({
    queryKey: ['ghost-tasks', project, 'counts'],
    queryFn: () => api.ghostTaskCounts(project),
    refetchInterval: 5000,
  })
  const total = Object.values(counts.data ?? {}).reduce((a, b) => a + b, 0)
  const q = useQuery({
    queryKey: ['ghost-tasks', project, state],
    queryFn: () => api.ghostTasks(project, state ? { state, limit: 1000 } : { per_state: 200 }),
    // Tasks move between states on their own as agents pick them up
    // and report back, so a table that only refreshed on navigation
    // would be describing a fleet that had moved on.
    refetchInterval: 5000,
  })

  // Only tick while something is actually in progress. Nothing
  // running means no timer, which matters because this table sits
  // on a page people leave open.
  const anyRunning = useMemo(
    () => (q.data ?? []).some((t) => LIVE.has(t.state)),
    [q.data])
  const now = useNow(anyRunning)

  // Memoised: a fresh array every render makes every memo in
  // TableGrid keyed on `columns` recompute, and TanStack rebuild
  // its column model from them.
  const columns: ColumnDef<GhostTaskRow>[] = useMemo(() => [
    {
      field: 'id', headerName: 'Task', width: 86, type: 'number',
      renderCell: (p) => (
        <Box sx={{ color: neon.pink, fontWeight: 700 }}>#{p.value}</Box>
      ),
    },
    {
      // Its place in its own queue -- the pool, or one ghost's -- which
      // is the order it goes out in. Sorted by `queue_order` so the
      // column reads top to bottom as the dispatcher will.
      field: 'queue_order', headerName: 'Queue', width: 92, type: 'number',
      sortComparator: queueComparator,
      renderCell: (p) => (p.row.queue_rank == null
        ? <Box component="span" sx={{ color: alpha(neon.muted, 0.3) }}>—</Box>
        : <Tooltip title={`Next ${p.row.queue_rank === 1 ? '' : `but ${p.row.queue_rank - 1} `}`
                          + `in ${p.row.agent_name ? `${p.row.agent_name}'s queue` : 'the pool'}; `
                          + `${p.row.band_rank} of ${p.row.band_size} at ${p.row.priority}.`}>
            <Box component="span" sx={{ color: neon.yellow, fontSize: 12 }}>
              {p.row.agent_name ? '' : 'pool '}#{p.row.queue_rank}
            </Box>
          </Tooltip>),
    },
    {
      field: 'priority', headerName: 'Priority', width: 92,
      type: 'singleSelect', valueOptions: [...TASK_PRIORITY_DISPLAY],
      // Band order, not alphabetical: alphabetical puts "critical"
      // between nothing and "high" and "low" before "normal".
      sortComparator: (a, b) =>
        TASK_PRIORITY_DISPLAY.indexOf(a as ShownPriority) - TASK_PRIORITY_DISPLAY.indexOf(b as ShownPriority),
      renderCell: (p) => <PriorityChip value={String(p.value ?? 'normal')} />,
    },
    {
      field: 'kind', headerName: 'Kind', width: 110,
      type: 'singleSelect', valueOptions: ['nmap', 'masscan', 'portscan', 'amass', 'gobuster', 'vhost', 'katana', 'screenshot', 'browse', 'nuclei', 'nuclei_tech', 'nuclei_confirm', 'nuclei_dast', 'httpx', 'dnsx', 'testssl', 'params', 'xss', 'jwt', 'jwt_active', 'graphql', 'smb_shares', 'replay', 'nslookup', 'reverse_ip', 'semgrep', 'trufflehog', 'osv', 'poc', 'secret_validate', 'shell', 'install'],
      renderCell: (p) => (
        <Chip size="small" label={p.value} sx={{
          height: 19, fontSize: 10.5, color: neon.cyan,
          bgcolor: alpha(neon.cyan, 0.13) }} />
      ),
    },
    {
      field: 'subject', headerName: 'On', flex: 1, minWidth: 180,
      renderCell: (p) => (
        <Tooltip title={String(p.value ?? '')}>
          <Box sx={{ fontFamily: `'Share Tech Mono', monospace`, fontSize: 12,
                     overflow: 'hidden', textOverflow: 'ellipsis' }}>
            {p.value}
          </Box>
        </Tooltip>
      ),
    },
    {
      field: 'state', headerName: 'Status', width: 124,
      type: 'singleSelect', // The words the rows carry (agents.py `_STATE`), not the stored
      // status: filtering on "done" matched nothing because rows say "complete".
      valueOptions: ['awaiting', 'in progress', 'cancelling', 'complete', 'not tested', 'failed', 'cancelled'],
      renderCell: (p) => {
        const c = STATE_COLOR[String(p.value)] ?? neon.muted
        return (
          <Box sx={{ color: c, fontWeight: 600, fontSize: 12 }}>
            {p.value === 'cancelling'
              ? (
                <Tooltip title={p.row.cancel_acked_at
                  ? 'The ghost has heard and is stopping it.'
                  : 'Asked to stop; the ghost hears on its next heartbeat.'}>
                  <span>cancelling…</span>
                </Tooltip>)
              : p.value === 'not tested'
                ? (
                  <Tooltip title="It ran, but the site answers a name that does not exist as it does a real one, so nothing can be said about it. Not a failure, and not 'nothing found'. Standing orders try it again after 7 days; Retry runs it now.">
                    <span>not tested</span>
                  </Tooltip>)
                : p.value}
            {/* How long it has been going. A task that has run for
                two minutes and one that has been wedged for three
                hours look identical otherwise, and the second is
                the one worth knowing about. Shown inline so it can
                be scanned down the column, with the full reading on
                hover. */}
            {LIVE.has(p.row.state) && p.row.started_at && (
              <Tooltip title={`Running for ${elapsedLong(
                now - new Date(String(p.row.started_at)).getTime())}`}>
                <Box component="span" sx={{ color: neon.muted,
                                            fontWeight: 400, fontSize: 11 }}>
                  {' '}{elapsed(now - new Date(String(p.row.started_at)).getTime())}
                </Box>
              </Tooltip>
            )}
            {p.row.attempts > 0 && p.row.state !== 'complete' && (
              <Tooltip title={`${p.row.attempts} failed attempt(s). Two are retried automatically; after that it waits for someone to restart it.`}>
                <Box component="span" sx={{ color: neon.muted, fontWeight: 400 }}>
                  {' '}×{p.row.attempts}
                </Box>
              </Tooltip>
            )}
          </Box>
        )
      },
    },
    {
      // "Which Ghost" — empty while pooled, which is a real state and
      // not missing data, so it says so rather than showing a blank.
      field: 'agent_name', headerName: 'Ghost', width: 170,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => (p.value
        ? <Box sx={{ color: neon.text, fontSize: 12 }}>{p.value}</Box>
        : <Tooltip title="Queued for the project, so no agent owns it yet. The routing mode decides who takes it.">
            <Box sx={{ color: alpha(neon.muted, 0.7), fontStyle: 'italic',
                       fontSize: 11.5 }}>pool</Box>
          </Tooltip>),
    },
    { field: 'created_at', headerName: 'Created', width: 108,
      renderCell: (p) => <Stamp value={p.value} /> },
    { field: 'started_at', headerName: 'Started', width: 108,
      renderCell: (p) => <Stamp value={p.value} /> },
    { field: 'finished_at', headerName: 'Finished', width: 108,
      renderCell: (p) => <Stamp value={p.value} /> },
    {
      field: 'notes', headerName: 'Notes', flex: 1.4, minWidth: 200,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => (p.value
        ? <Tooltip title={String(p.value)}>
            <Box sx={{ color: p.row.state === 'failed' ? neon.red : neon.muted,
                       fontSize: 11.5, overflow: 'hidden',
                       textOverflow: 'ellipsis' }}>
              {p.value}
            </Box>
          </Tooltip>
        : <Box component="span" sx={{ color: alpha(neon.muted, 0.3) }}>—</Box>),
    },
    {
      field: 'actions', headerName: '', width: 52, sortable: false,
      filterable: false, align: 'center', headerAlign: 'center',
      renderCell: (p) => {
        if (!canWrite(project)) return null
        // Waiting (move, prioritize, cancel), running (terminate),
        // failed or not tested (retry). A finished or cancelling task has nothing.
        if (!['awaiting', 'in progress', 'failed', 'not tested'].includes(p.row.state)) return null
        return (
          <TaskActions onOpen={(el) => setMenu({ row: p.row, anchor: { el } })} />
        )
      },
    },
  ], [canWrite, now, project])

  return (
    <>
      <DataTable
        // Its own id, so sort, filters, column visibility and density are
        // remembered per browser and separately from the fleet table
        // above it.
        tableId="ghost-tasks"
        exportAll={() => allPages(async (limit, offset) => ({
          items: await api.ghostTasks(project, { limit, offset, state: state ?? undefined }) }), 5000)}
        note={counts.data && (q.data?.length ?? 0) < (state ? counts.data[state] ?? 0 : total)
          ? `newest ${q.data?.length ?? 0}${state ? '' : ' (up to 200 of each status)'} of `
            + `${(state ? counts.data[state] ?? 0 : total).toLocaleString()} tasks` : undefined}
        extraActions={
          <Stack direction="row" spacing={0.5} sx={{ flexWrap: 'wrap' }}>
            {[null, 'awaiting', 'in progress', 'cancelling', 'complete', 'not tested', 'failed', 'cancelled']
              .filter((s) => s === null || s === state || (counts.data?.[s] ?? 0) > 0)
              .map((s) => (
                <Chip key={s ?? 'all'} size="small" clickable aria-pressed={state === s}
                  variant={state === s ? 'filled' : 'outlined'}
                  label={`${s ?? 'all'} ${(s ? counts.data?.[s] ?? 0 : total).toLocaleString()}`}
                  onClick={() => setState(s)}
                  sx={{ height: 22, fontSize: 11, color: s ? STATE_COLOR[s] : neon.text }} />
              ))}
          </Stack>
        }
        rows={q.data ?? []}
        columns={columns as ColumnDef[]}
        loading={q.isLoading}
        error={q.error as Error | null}
        initialSort={{ field: 'queue_order', sort: 'asc' }}
        onRowContextMenu={(row: GhostTaskRow, e) => {
          // Only where there is something to do; anywhere else the
          // browser's own menu (copy, inspect) is the useful one.
          if (!canWrite(project)) return
          if (!['awaiting', 'in progress', 'failed', 'not tested'].includes(row.state)) return
          e.preventDefault()
          setMenu({ row, anchor: { x: e.clientX, y: e.clientY } })
        }}
        onRowClick={(row) => {
          // Finished tasks with output open the detail modal -- a
          // cancelled one included, for its partial output. A running
          // one opens it too: that is where it is watched and stopped.
          if (LIVE.has(row.state)
              || (['complete', 'cancelled', 'not tested'].includes(row.state)
                  && row.has_output)) {
            setSelectedTask(row.id)
          }
        }}
      />
      <TaskDetailModal
        project={project}
        taskId={selectedTask}
        onClose={() => setSelectedTask(null)}
      />
      <TaskQueueMenu
        project={project}
        task={menu && {
          id: menu.row.id,
          queued: menu.row.state === 'awaiting',
          failed: menu.row.state === 'failed' || menu.row.state === 'not tested',
          running: menu.row.state === 'in progress',
          kind: menu.row.kind,
          subject: menu.row.subject,
          agent: menu.row.agent_name,
          priority: menu.row.priority,
          band_rank: menu.row.band_rank,
          band_size: menu.row.band_size,
        }}
        anchor={menu?.anchor ?? null}
        onClose={() => setMenu(null)}
      />
    </>
  )
}
