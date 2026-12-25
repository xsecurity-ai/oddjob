import { useState } from 'react'
import {
  Alert, Box, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  Stack, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import RocketIcon from '@mui/icons-material/RocketLaunch'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type Mission } from '../lib/api'
import { neon } from '../theme'

const COLOR: Record<Mission['status'], string> = {
  running: neon.cyan, waiting: neon.purple, paused: neon.pink, done: neon.cyan,
  stopped: neon.muted, exhausted: neon.muted, failed: neon.pink,
}

const message = (e: unknown) => (e instanceof Error ? e.message : String(e))

/** Start, watch and stop the agent's missions on this project. The bar
 *  shows the live one, else the one that wrote the chat in view. */
export function MissionBar({ project, thread, configured, onOpen }: {
  project: string
  thread: number | null
  configured: boolean
  onOpen: (thread: number) => void
}) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [goal, setGoal] = useState('')
  const [turns, setTurns] = useState('10')
  const [minutes, setMinutes] = useState('120')
  const [tokens, setTokens] = useState('500000')

  const missions = useQuery({
    queryKey: ['agent-missions', project],
    queryFn: () => api.missions(project),
    refetchInterval: (q) => (q.state.data?.some((m) => m.active || m.writing) ? 5000 : 30000),
  })
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['agent-missions', project] })
    void qc.invalidateQueries({ queryKey: ['agent-sessions', project] })
  }
  const start = useMutation({
    mutationFn: () => api.startMission(project, {
      goal, max_turns: Number(turns), max_minutes: Number(minutes),
      max_tokens: Number(tokens),
    }),
    onSuccess: (m) => {
      setOpen(false)
      setGoal('')
      refresh()
      onOpen(m.thread)
    },
  })
  const stop = useMutation({
    mutationFn: (id: number) => api.stopMission(project, id),
    onSettled: refresh,
  })

  const live = missions.data?.find((m) => m.active)
  // The live one first: its Watch and Stop must be reachable from any chat.
  const shown = live ?? missions.data?.find((m) => m.thread === thread)
  const failed = missions.error ?? stop.error

  return (
    <Box sx={{ px: 1.5, py: 0.8, borderBottom: `1px solid ${alpha(neon.cyan, 0.2)}` }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        {shown && <>
          <Chip size="small" variant="outlined" label={`Mission: ${shown.status}`}
            sx={{ color: COLOR[shown.status], borderColor: COLOR[shown.status] }} />
          <Tooltip title={shown.goal}>
            <Typography noWrap sx={{ fontSize: 12, maxWidth: 260 }}>{shown.goal}</Typography>
          </Tooltip>
          <Typography sx={{ fontSize: 11, color: neon.muted }}>
            turn {shown.turns_used}/{shown.max_turns} ·{' '}
            {shown.tokens_used.toLocaleString()}/{shown.max_tokens.toLocaleString()} tokens
            {shown.reason ? ` · ${shown.reason}` : ''}
          </Typography>
        </>}
        <Box sx={{ flex: 1 }} />
        {shown && shown.thread !== thread && (
          <Button size="small" onClick={() => onOpen(shown.thread)}>Watch</Button>
        )}
        {shown?.active && (
          <Button size="small" color="error" disabled={stop.isPending}
            onClick={() => stop.mutate(shown.id)}>
            Stop
          </Button>
        )}
        <Tooltip title={live ? 'One mission at a time on a project' : ''}>
          <span>
            <Button size="small" startIcon={<RocketIcon />}
              disabled={!configured || !!live || missions.isLoading}
              onClick={() => { start.reset(); setOpen(true) }}>
              New mission
            </Button>
          </span>
        </Tooltip>
      </Stack>
      {shown?.report && (
        <Typography sx={{ fontSize: 12, mt: 0.5, maxHeight: 96, overflow: 'auto',
                          whiteSpace: 'pre-wrap' }}>
          {shown.report}
        </Typography>
      )}
      {failed && <Alert severity="error" variant="outlined">{message(failed)}</Alert>}

      <Dialog open={open} onClose={() => setOpen(false)} fullWidth maxWidth="sm">
        <DialogTitle>New mission</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ pt: 1 }}>
            <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
              The agent works at this goal on its own, with your rights, until it
              reports done, a budget runs out or someone stops it. Scope, the rules
              of engagement and approval rules apply. It can queue discovery scans
              only, and writes nothing unless agent writes are enabled.
            </Typography>
            <TextField label="Goal" multiline minRows={3} autoFocus value={goal}
              onChange={(e) => setGoal(e.target.value)}
              slotProps={{ htmlInput: { maxLength: 4000 } }} />
            <Stack direction="row" spacing={1}>
              <TextField label="Turns (1-50)" type="number" size="small" value={turns}
                onChange={(e) => setTurns(e.target.value)} />
              <TextField label="Minutes (1-1440)" type="number" size="small" value={minutes}
                onChange={(e) => setMinutes(e.target.value)} />
              <TextField label="Tokens" type="number" size="small" value={tokens}
                onChange={(e) => setTokens(e.target.value)} />
            </Stack>
            {start.error && <Alert severity="error">{message(start.error)}</Alert>}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setOpen(false)}>Cancel</Button>
          <Button variant="contained" disabled={!goal.trim() || start.isPending}
            onClick={() => start.mutate()}>
            Start
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}
