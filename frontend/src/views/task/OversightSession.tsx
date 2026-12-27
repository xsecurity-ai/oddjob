import { Alert, Box, Chip, Stack, Typography } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { api, type MissionEvents } from '../../lib/api'
import { neon } from '../../theme'
import { Follow } from './Follow'
import { message, when } from './format'

const KIND: Record<MissionEvents['items'][number]['kind'], string> = {
  status: 'Status', approval: 'Approval', model: 'Model', task: 'Ghost task', control: 'Person',
}
const ROLE = { orchestrator: 'Orchestrator', planner: 'Planner', minion: 'Minion' }

/** What happened to the task, from records kept anyway. Nothing to write to. */
export function OversightSession({ project, mission }: { project: string; mission: number }) {
  const events = useQuery({
    queryKey: ['agent-missions', project, mission, 'events'],
    queryFn: () => api.missionEvents(project, mission),
    refetchInterval: 10000,
  })
  const items = events.data?.items ?? []
  return <>
    <Box sx={{ px: 1.5, py: 1 }}>
      <Typography component="h2" sx={{ fontWeight: 700, fontSize: 14 }}>Oversight</Typography>
      <Typography sx={{ fontSize: 12, color: neon.muted }}>
        Status changes, approvals, model changes, Ghost tasks and what people did. Read only.
      </Typography>
    </Box>
    {events.error && <Alert severity="error">{message(events.error)}</Alert>}
    <Follow mark={items.length}>
      {events.data?.truncated && <Typography sx={{ fontSize: 12, color: neon.muted, mb: 1 }}>
        Older events are left out.</Typography>}
      {events.data && !items.length && <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
        Nothing recorded yet.</Typography>}
      {items.map((e, i) => (
        <Stack key={i} direction="row" spacing={1} useFlexGap sx={{ py: 0.4, alignItems: 'baseline', flexWrap: 'wrap' }}>
          <Typography sx={{ fontSize: 11.5, color: neon.muted, width: 165, flexShrink: 0 }}>{when(e.at)}</Typography>
          <Chip size="small" variant="outlined" label={KIND[e.kind]} sx={{ height: 19, fontSize: 11, width: 84, flexShrink: 0 }} />
          <Typography sx={{ fontSize: 12.5, flex: 1, minWidth: 200, wordBreak: 'break-word' }}>
            <Box component="span" sx={{ color: neon.muted }}>
              {ROLE[e.role]}{e.job_id ? ` #${e.job_id}` : ''}:</Box> {e.text}
          </Typography>
        </Stack>
      ))}
    </Follow>
  </>
}
