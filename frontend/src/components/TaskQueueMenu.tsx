import { useState, type MouseEvent } from 'react'
import {
  Alert, Box, Chip, Divider, ListItemIcon, ListItemText, Menu, MenuItem,
  Snackbar, alpha,
} from '@mui/material'
import ArrowUpwardIcon from '@mui/icons-material/ArrowUpwardOutlined'
import ArrowDownwardIcon from '@mui/icons-material/ArrowDownwardOutlined'
import VerticalAlignTopIcon from '@mui/icons-material/VerticalAlignTopOutlined'
import VerticalAlignBottomIcon from '@mui/icons-material/VerticalAlignBottomOutlined'
import PlayArrowIcon from '@mui/icons-material/PlayArrowOutlined'
import ReplayIcon from '@mui/icons-material/ReplayOutlined'
import FlagIcon from '@mui/icons-material/FlagOutlined'
import ChevronRightIcon from '@mui/icons-material/ChevronRight'
import CheckIcon from '@mui/icons-material/Check'
import StopIcon from '@mui/icons-material/StopCircleOutlined'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import {
  api, TASK_PRIORITIES, type QueueMove, type TaskPriority,
} from '../lib/api'
import { neon } from '../theme'
import { CancelTaskDialog, type CancelTarget } from './CancelTaskDialog'

/**
 * The colors of the four bands. Red for critical because it is the one
 * that overtakes even an operator's own replay; low is muted because it
 * is the one that waits for everything else.
 */
export function priorityColor(p: string | null | undefined): string {
  switch (p) {
    case 'launch':
    case 'critical': return neon.red
    case 'high': return neon.orange
    case 'low': return neon.muted
    default: return neon.cyan
  }
}

/** A small chip naming a task's band. */
export function PriorityChip({ value }: { value: string | null | undefined }) {
  const p = value ?? 'normal'
  const c = priorityColor(p)
  return (
    <Chip size="small" label={p} sx={{
      height: 18, fontSize: 10, color: c, bgcolor: alpha(c, 0.14),
      fontWeight: p === 'critical' || p === 'launch' ? 700 : 500,
    }} />
  )
}

/** What the menu needs to know about the task it was opened on. */
export interface QueueMenuTask {
  id: number
  /** Still waiting. Only waiting work can be moved or reprioritized. */
  queued: boolean
  failed?: boolean
  /** On a ghost now, and not already being cancelled: it can be
   *  terminated. */
  running?: boolean
  /** For the cancel confirmation, which names what it is stopping. */
  kind?: string
  subject?: string
  agent?: string | null
  priority: TaskPriority | string
  /** Place within its band of its own queue, and the band's size. The
   *  server computes both with the dispatcher's ordering, so "already at
   *  the top" here is what the dispatcher thinks too. */
  band_rank: number | null
  band_size: number | null
}

/** Where to open: at the pointer for a right-click, or under a button. */
export type MenuAnchor = { x: number; y: number } | { el: HTMLElement }

/**
 * Right-click (or ⋮) on a Ghost task: move it within its queue, change
 * its priority, launch it now, retry it if it failed, or cancel it --
 * take it out of the queue, or terminate it if it is running.
 *
 * Moves are within the task's BAND of its own queue — one agent's
 * addressed work, or the pool — because that is all it competes with:
 * top of normal is still behind every high task, and the menu says so
 * rather than offering a move that would look like it did nothing.
 * Moves that cannot happen (already first, already last) are disabled.
 */
export function TaskQueueMenu({ project, task, anchor, onClose, allowLaunch = true,
                               allowCancel = true }: {
  project: string
  task: QueueMenuTask | null
  anchor: MenuAnchor | null
  onClose: () => void
  /** The queue dialog has no use for "launch now"; the table does. */
  allowLaunch?: boolean
  /** The queue dialog has its own delete button on every row. */
  allowCancel?: boolean
}) {
  const qc = useQueryClient()
  const [sub, setSub] = useState<HTMLElement | null>(null)
  const [err, setErr] = useState<string | null>(null)
  // Copied out of `task` when chosen: the menu closes as the dialog
  // opens, and the parent clears `task` with it.
  const [confirm, setConfirm] = useState<CancelTarget | null>(null)

  const refresh = async () => {
    await qc.invalidateQueries({ queryKey: ['ghost-tasks', project] })
    await qc.invalidateQueries({ queryKey: ['ghost-queue', project] })
  }
  const fail = (e: unknown) => setErr(e instanceof Error ? e.message : String(e))

  const move = useMutation({
    mutationFn: ({ id, dir }: { id: number; dir: QueueMove }) =>
      api.reorderGhostTask(project, id, dir),
    onSuccess: refresh, onError: fail,
  })
  const prio = useMutation({
    mutationFn: ({ id, p }: { id: number; p: TaskPriority }) =>
      api.setGhostTasksPriority(project, [id], p),
    onSuccess: refresh, onError: fail,
  })
  const launch = useMutation({
    mutationFn: (id: number) => api.launchGhostTask(project, id),
    onSuccess: refresh, onError: fail,
  })
  const retry = useMutation({
    mutationFn: (id: number) => api.retryGhostTask(project, id),
    onSuccess: async () => {
      await refresh()
      await qc.invalidateQueries({ queryKey: ['ghost-routing', project] })
      await qc.invalidateQueries({ queryKey: ['ghost-agents', project] })
      await qc.invalidateQueries({ queryKey: ['agents', project] })
    },
    onError: fail,
  })

  const close = () => { setSub(null); onClose() }
  const act = (fn: () => void) => { fn(); close() }

  const open = !!anchor && !!task
  const first = !task?.band_rank || task.band_rank <= 1
  const last = !task?.band_rank || !task.band_size || task.band_rank >= task.band_size
  const band = String(task?.priority ?? 'normal')

  const moves: Array<[QueueMove, string, typeof ArrowUpwardIcon, boolean]> = [
    ['top', 'Move to top', VerticalAlignTopIcon, first],
    ['up', 'Move up', ArrowUpwardIcon, first],
    ['down', 'Move down', ArrowDownwardIcon, last],
    ['bottom', 'Move to bottom', VerticalAlignBottomIcon, last],
  ]

  const items = task ? [
    ...(task.queued ? [
      <Box key="hdr" sx={{ px: 2, pt: 0.5, pb: 0.75, fontSize: 10.5,
                           color: neon.muted, maxWidth: 260 }}>
        #{task.id} · {task.band_rank ?? '?'} of {task.band_size ?? '?'} in
        its {band} band
      </Box>,
      ...moves.map(([dir, label, Icon, disabled]) => (
        <MenuItem key={dir} dense disabled={disabled}
          onClick={() => act(() => move.mutate({ id: task.id, dir }))}>
          <ListItemIcon><Icon fontSize="small" /></ListItemIcon>
          <ListItemText>{label}</ListItemText>
        </MenuItem>
      )),
      <Divider key="d1" />,
      <MenuItem key="prio" dense onClick={(e) => setSub(e.currentTarget)}
        onKeyDown={(e) => { if (e.key === 'ArrowRight') setSub(e.currentTarget) }}>
        <ListItemIcon><FlagIcon fontSize="small" sx={{ color: priorityColor(band) }} /></ListItemIcon>
        <ListItemText>Priority</ListItemText>
        <ChevronRightIcon fontSize="small" sx={{ ml: 2, color: neon.muted }} />
      </MenuItem>,
      ...(allowLaunch ? [
        <MenuItem key="launch" dense onClick={() => act(() => launch.mutate(task.id))}>
          <ListItemIcon><PlayArrowIcon fontSize="small" /></ListItemIcon>
          <ListItemText>Launch now</ListItemText>
        </MenuItem>,
      ] : []),
    ] : []),
    ...(task.failed ? [
      <MenuItem key="retry" dense onClick={() => act(() => retry.mutate(task.id))}>
        <ListItemIcon><ReplayIcon fontSize="small" /></ListItemIcon>
        <ListItemText>Retry</ListItemText>
      </MenuItem>,
    ] : []),
    ...(allowCancel && (task.queued || task.running) ? [
      <Divider key="d2" />,
      <MenuItem key="cancel" dense
        onClick={() => act(() => setConfirm({
          id: task.id, kind: task.kind ?? 'task', subject: task.subject ?? `#${task.id}`,
          running: !!task.running, agent: task.agent ?? null }))}>
        <ListItemIcon><StopIcon fontSize="small" sx={{ color: neon.red }} /></ListItemIcon>
        <ListItemText>{task.running ? 'Terminate…' : 'Cancel…'}</ListItemText>
      </MenuItem>,
    ] : []),
  ] : []

  return (
    <>
      <Menu
        open={open}
        onClose={close}
        {...(anchor && 'el' in anchor
          ? { anchorEl: anchor.el }
          : { anchorReference: 'anchorPosition' as const,
              anchorPosition: anchor ? { top: anchor.y, left: anchor.x } : undefined })}
        // A right-click on the open menu's backdrop should close it, not
        // open the browser's own menu on top of it.
        onContextMenu={(e: MouseEvent) => { e.preventDefault(); close() }}
      >
        {items}
      </Menu>
      <Menu open={open && !!sub} anchorEl={sub} onClose={() => setSub(null)}
        anchorOrigin={{ vertical: 'top', horizontal: 'right' }}
        transformOrigin={{ vertical: 'top', horizontal: 'left' }}>
        {TASK_PRIORITIES.map((p) => (
          <MenuItem key={p} dense selected={p === band}
            onClick={() => act(() => { if (task && p !== band) prio.mutate({ id: task.id, p }) })}>
            <ListItemIcon>
              {p === band ? <CheckIcon fontSize="small" /> : null}
            </ListItemIcon>
            <ListItemText>
              <Box component="span" sx={{ color: priorityColor(p), textTransform: 'capitalize' }}>
                {p}
              </Box>
            </ListItemText>
          </MenuItem>
        ))}
      </Menu>
      {/* The usual failure is a race: an agent took the task while the
          menu was open. Said, rather than a row that refuses to move. */}
      <CancelTaskDialog project={project} task={confirm}
        onClose={() => setConfirm(null)} />
      <Snackbar open={!!err} autoHideDuration={6000} onClose={() => setErr(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}>
        <Alert severity="error" variant="filled" onClose={() => setErr(null)}
          sx={{ fontSize: 12.5 }}>
          {err}
        </Alert>
      </Snackbar>
    </>
  )
}
