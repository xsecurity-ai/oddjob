import { useState } from 'react'
import {
  Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle, Stack, TextField, Typography,
} from '@mui/material'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { neon } from '../theme'
import { LIMITS, limitsBody, limitsOk, TaskLimits } from './TaskLimits'

/** What a task is confined to: a whole host, or (with `port`) one service. */
export interface TaskScope {
  project: string
  host: string
  port?: number
  protocol?: string
  /** The service's name, for the goal's wording. */
  service?: string | null
}

/** The goal a task on this target starts from, for the person to edit. */
export function startingGoal({ host, port, protocol, service }: TaskScope): string {
  if (port == null) {
    return `Find as many real vulnerabilities as you can on ${host}. Start by going through `
      + 'everything recorded about it: services, web pages, findings, log book, notes and earlier '
      + 'scans. See what was already tried and do not repeat it. Work through each lead in depth, '
      + 'chain weaknesses where one opens another, and prove what you report.'
  }
  const at = `${service && service !== 'UNKNOWN' ? `${service} on ` : ''}port ${port}/${protocol ?? 'tcp'}`
  return `Find every vulnerability you can in one service: ${at} of ${host}. Stay on it and go as `
    + 'deep as it allows: version and configuration, every function you can reach, input handling, '
    + 'authentication and access control, flaws known for this exact version, and chains between '
    + 'weaknesses. See what was already tried and do not repeat it. Prove what you report.'
}

export function TargetTaskDialog({ scope, label, onClose, onStarted, onRefused }: {
  scope: TaskScope
  label: string
  onClose: () => void
  onStarted: (id: number) => void
  onRefused: () => void
}) {
  const qc = useQueryClient()
  const [goal, setGoal] = useState(() => startingGoal(scope))
  const [limits, setLimits] = useState(LIMITS)
  const start = useMutation({
    mutationFn: () => api.startTargetTask(scope.project, {
      host: scope.host, port: scope.port, protocol: scope.protocol, goal,
      passes: Number(limits.passes), ...limitsBody(limits),
    }),
    onSuccess: (t) => {
      void qc.invalidateQueries({ queryKey: ['agent-missions'] })
      void qc.invalidateQueries({ queryKey: ['approvals'] })
      onStarted(t.id)
    },
    // It may be that somebody else has just started one.
    onError: onRefused,
  })
  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="sm" onClick={(e) => e.stopPropagation()}>
      <DialogTitle>New task on {label}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
            The agent works on {scope.port == null ? 'this target' : 'this one service'} only,
            through a Ghost, whatever the goal says. This project&apos;s rules of engagement and
            approvals apply, to starting it too.
          </Typography>
          <TextField label="Goal" multiline minRows={4} autoFocus value={goal}
            onChange={(e) => setGoal(e.target.value)}
            slotProps={{ htmlInput: { maxLength: 4000 } }} />
          <TaskLimits passes value={limits} onChange={setLimits} />
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            Each pass asks for something the one before did not do. It ends sooner when a limit is
            reached or two passes in a row do nothing new.
          </Typography>
          {start.error && <Alert severity="error">{start.error.message}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="contained" onClick={() => start.mutate()}
          disabled={!goal.trim() || !limitsOk(limits) || start.isPending}>Start</Button>
      </DialogActions>
    </Dialog>
  )
}
