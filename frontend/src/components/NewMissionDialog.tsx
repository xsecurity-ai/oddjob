import { useState } from 'react'
import {
  Alert, Button, Checkbox, Dialog, DialogActions, DialogContent, DialogTitle,
  FormControlLabel, Stack, TextField, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type Mission, type MissionWarnings } from '../lib/api'
import { neon } from '../theme'

export const MISSION_COLOR: Record<Mission['status'], string> = {
  running: neon.cyan, waiting: neon.purple, paused: neon.pink, done: neon.cyan,
  stopped: neon.muted, exhausted: neon.muted, failed: neon.pink,
}

const message = (e: unknown) => (e instanceof Error ? e.message : String(e))

/** What could act on a mission's results here, one line each. */
function risks(w: MissionWarnings): string[] {
  const out = []
  if (w.automation.length) {
    out.push(`Automation is on for this project (${w.automation.join(', ')}). `
      + 'It may act on what the mission finds or scans without anyone asking.')
  }
  if (w.shared_targets) {
    out.push(`${w.shared_targets.toLocaleString()} ${w.shared_targets === 1
      ? 'host here is' : 'hosts here are'} shared with another project. The `
      + 'other project\'s automation may act on what the mission does to them.')
  }
  return out
}

/** The one way to start a mission, from the chat and from the Tasks page. */
export function NewMissionDialog({ project, title = 'New mission', onClose, onStarted }: {
  project: string
  title?: string
  onClose: () => void
  onStarted: (m: Mission) => void
}) {
  const qc = useQueryClient()
  const [goal, setGoal] = useState('')
  const [turns, setTurns] = useState('500')
  const [minutes, setMinutes] = useState('240')
  const [tokens, setTokens] = useState('')
  const [accepted, setAccepted] = useState(false)

  // Asked afresh each time: a setting may have changed a minute ago.
  const warnings = useQuery({
    queryKey: ['mission-warnings', project],
    queryFn: () => api.missionWarnings(project),
    staleTime: 0, gcTime: 0,
  })
  const found = warnings.data ? risks(warnings.data) : []
  const cleared = !!warnings.data && (!found.length || accepted)

  const start = useMutation({
    mutationFn: () => api.startMission(project, {
      goal, max_turns: Number(turns), max_minutes: Number(minutes),
      max_tokens: Number(tokens),
    }),
    onSuccess: (m) => {
      void qc.invalidateQueries({ queryKey: ['agent-missions', project] })
      void qc.invalidateQueries({ queryKey: ['agent-sessions', project] })
      onStarted(m)
    },
  })

  return (
    <Dialog open onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
            The agent works at this goal on its own, with your rights, across this
            project&apos;s scope, until it reports done, a budget runs out or
            someone stops it. The rules of engagement and approval rules apply. It
            can queue discovery scans only, and writes nothing unless agent writes
            are enabled.
          </Typography>
          <TextField label="Goal" multiline minRows={3} autoFocus value={goal}
            onChange={(e) => setGoal(e.target.value)}
            slotProps={{ htmlInput: { maxLength: 4000 } }} />
          <Stack direction="row" spacing={1}>
            <TextField label="Turns (1-1000)" type="number" size="small" value={turns}
              onChange={(e) => setTurns(e.target.value)} />
            <TextField label="Minutes (1-1440)" type="number" size="small" value={minutes}
              onChange={(e) => setMinutes(e.target.value)} />
            <TextField label="Tokens" type="number" size="small" value={tokens}
              placeholder="No limit" onChange={(e) => setTokens(e.target.value)}
              slotProps={{ inputLabel: { shrink: true } }} />
          </Stack>
          {found.length > 0 && (
            <Alert severity="warning">
              {found.map((line) => <Typography key={line} sx={{ fontSize: 12.5, mb: 0.5 }}>{line}</Typography>)}
              <FormControlLabel label="Start anyway"
                control={<Checkbox size="small" checked={accepted}
                  onChange={(e) => setAccepted(e.target.checked)} />} />
            </Alert>
          )}
          {warnings.error && <Alert severity="error">
            Could not check this project&apos;s automation: {message(warnings.error)}
          </Alert>}
          {start.error && <Alert severity="error">{message(start.error)}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="contained"
          disabled={!goal.trim() || !cleared || start.isPending}
          onClick={() => start.mutate()}>
          Start
        </Button>
      </DialogActions>
    </Dialog>
  )
}
