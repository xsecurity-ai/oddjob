import { useState } from 'react'
import {
  Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle,
  Typography, alpha,
} from '@mui/material'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api, type TaskCancelled } from '../lib/api'
import { neon } from '../theme'

/** What the confirmation needs to say which task it is about. */
export interface CancelTarget {
  id: number
  kind: string
  subject: string
  /** On a ghost now. A waiting task is only removed from the queue. */
  running: boolean
  agent?: string | null
}

/** The question, in words an operator can check before saying yes.
 *  Exported for the logic tests. */
export function cancelQuestion(t: CancelTarget): string {
  return t.running
    ? `Terminate running ${t.kind} on ${t.subject}`
      + `${t.agent ? ` (on ${t.agent})` : ''}? Partial output is kept.`
    : `Remove queued ${t.kind} on ${t.subject} from the queue? `
      + 'Nothing has been sent yet.'
}

/**
 * "Are you sure?" for cancelling a Ghost task, and the request itself.
 *
 * A confirmation because stopping a scan cannot be undone: a restart
 * starts it again from nothing. The running case says what happens to
 * the output, because "terminate" alone reads as "and lose it" -- the
 * server keeps whatever the scanner had written, unimported, for an
 * operator to read or import by hand.
 */
export function CancelTaskDialog({ project, task, onClose, onDone }: {
  project: string
  task: CancelTarget | null
  onClose: () => void
  onDone?: (r: TaskCancelled) => void
}) {
  const qc = useQueryClient()
  const [err, setErr] = useState<string | null>(null)
  const cancel = useMutation({
    mutationFn: (id: number) => api.cancelGhostTask(project, id),
    onSuccess: async (r) => {
      setErr(null)
      await qc.invalidateQueries({ queryKey: ['ghost-tasks', project] })
      await qc.invalidateQueries({ queryKey: ['ghost-queue', project] })
      await qc.invalidateQueries({ queryKey: ['ghost-task-detail', project] })
      await qc.invalidateQueries({ queryKey: ['agents', project] })
      onDone?.(r)
      onClose()
    },
    // Said, not swallowed: the usual failure is that the task finished
    // while the dialog was open, which is worth reading.
    onError: (e) => setErr(e instanceof Error ? e.message : String(e)),
  })
  const close = () => { setErr(null); onClose() }

  return (
    <Dialog open={!!task} onClose={close} maxWidth="xs" fullWidth
      slotProps={{ paper: { sx: {
        backgroundColor: alpha(neon.paper, 0.97), backgroundImage: 'none',
        border: `1px solid ${alpha(neon.red, 0.5)}`,
      } } }}>
      <DialogTitle sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 13,
                         letterSpacing: '0.14em', color: neon.red }}>
        {task?.running ? 'TERMINATE' : 'CANCEL'} TASK #{task?.id}
      </DialogTitle>
      <DialogContent>
        <Typography sx={{ fontSize: 13, color: neon.text }}>
          {task ? cancelQuestion(task) : ''}
        </Typography>
        {task?.running && (
          <Typography sx={{ fontSize: 11.5, color: neon.muted, mt: 1 }}>
            The ghost stops it on its next heartbeat: the scanner is asked to
            exit and killed ten seconds later if it has not. What it found so
            far stays on the task and is not imported. It is not retried.
          </Typography>
        )}
        {err && (
          <Alert severity="error" variant="outlined" sx={{ mt: 1.5, fontSize: 12.5 }}>
            {err}
          </Alert>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={close} sx={{ color: neon.muted }}>Keep it</Button>
        <Button disabled={!task || cancel.isPending}
          onClick={() => task && cancel.mutate(task.id)}
          sx={{ color: neon.red }}>
          {cancel.isPending ? 'Cancelling…' : task?.running ? 'Terminate' : 'Cancel task'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}
