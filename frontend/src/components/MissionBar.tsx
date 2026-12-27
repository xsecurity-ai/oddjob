import { useState } from 'react'
import {
  Alert, Box, Button, Chip, Stack, Tooltip, Typography, alpha,
} from '@mui/material'
import RocketIcon from '@mui/icons-material/RocketLaunch'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { MISSION_COLOR, NewMissionDialog } from './NewMissionDialog'
import { neon } from '../theme'

const message = (e: unknown) => (e instanceof Error ? e.message : String(e))

/** Start, watch and stop the agent's missions on this project. The bar
 *  shows the open one that writes the chat in view, else the newest open one,
 *  else the one that wrote this chat. */
export function MissionBar({ project, thread, configured, onOpen }: {
  project: string
  thread: number | null
  configured: boolean
  onOpen: (thread: number) => void
}) {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)

  const missions = useQuery({
    queryKey: ['agent-missions', project],
    queryFn: () => api.missions(project),
    refetchInterval: (q) => (q.state.data?.some((m) => m.active || m.writing) ? 5000 : 30000),
  })
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['agent-missions', project] })
    void qc.invalidateQueries({ queryKey: ['agent-sessions', project] })
  }
  const stop = useMutation({
    mutationFn: (id: number) => api.stopMission(project, id),
    onSettled: refresh,
  })

  const going = missions.data?.filter((m) => m.active) ?? []
  // An open one first: its Watch and Stop must be reachable from any chat.
  const shown = going.find((m) => m.thread === thread) ?? going[0]
    ?? missions.data?.find((m) => m.thread === thread)
  const failed = missions.error ?? stop.error

  return (
    <Box sx={{ px: 1.5, py: 0.8, borderBottom: `1px solid ${alpha(neon.cyan, 0.2)}` }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        {shown && <>
          <Chip size="small" variant="outlined" label={`Mission: ${shown.status}`}
            sx={{ color: MISSION_COLOR[shown.status], borderColor: MISSION_COLOR[shown.status] }} />
          <Tooltip title={shown.goal}>
            <Typography noWrap sx={{ fontSize: 12, maxWidth: 260 }}>{shown.goal}</Typography>
          </Tooltip>
          <Typography sx={{ fontSize: 11, color: neon.muted }}>
            turn {shown.turns_used}/{shown.max_turns} ·{' '}
            {shown.tokens_used.toLocaleString()}{shown.max_tokens
              ? `/${shown.max_tokens.toLocaleString()}` : ''} tokens
            {shown.reason ? ` · ${shown.reason}` : ''}
            {shown.queue_place ? ` · number ${shown.queue_place} in line` : ''}
            {going.length > 1 ? ` · ${going.length - 1} more open, in AI → Tasks` : ''}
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
        <Button size="small" startIcon={<RocketIcon />} disabled={!configured}
          onClick={() => setOpen(true)}>
          New mission
        </Button>
      </Stack>
      {shown?.report && (
        <Typography sx={{ fontSize: 12, mt: 0.5, maxHeight: 96, overflow: 'auto',
                          whiteSpace: 'pre-wrap' }}>
          {shown.report}
        </Typography>
      )}
      {failed && <Alert severity="error" variant="outlined">{message(failed)}</Alert>}

      {open && <NewMissionDialog project={project} onClose={() => setOpen(false)}
        onStarted={(m) => { setOpen(false); onOpen(m.thread) }} />}
    </Box>
  )
}
