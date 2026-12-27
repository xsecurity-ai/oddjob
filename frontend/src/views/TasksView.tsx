import { useState } from 'react'
import { Box, Button } from '@mui/material'
import RocketIcon from '@mui/icons-material/RocketLaunch'
import { useQuery } from '@tanstack/react-query'
import { NewMissionDialog } from '../components/NewMissionDialog'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { push, useRouteId } from '../lib/route'
import { JobQueue } from './JobQueue'
import { TaskPage } from './task/TaskPage'

/** The queue of AI work (JobQueue), and a task opened from it. */
export function TasksView({ project }: { project: string | null }) {
  const { canWrite } = useAuth()
  const [open, setOpen] = useRouteId('aitask')
  const [creating, setCreating] = useState(false)
  const missions = useQuery({
    queryKey: ['agent-missions', project, 'all'],
    queryFn: () => api.missions(project as string, 100),
    enabled: !!project,
    refetchInterval: (q) => (q.state.data?.some((m) => m.active) ? 5000 : 30000),
  })
  const live = missions.data?.some((m) => m.active)

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {open !== null && project
        ? <TaskPage key={open} project={project} id={open} canWrite={canWrite(project)}
            onBack={() => push({ view: 'aitasks', project })} />
        : <JobQueue project={project} onOpenTask={setOpen}
            actions={project && canWrite(project) && (
              <Button size="small" startIcon={<RocketIcon />} variant="outlined"
                disabled={live || missions.isLoading} onClick={() => setCreating(true)}>
                New task
              </Button>
            )} />}
      {creating && project && <NewMissionDialog project={project} title="New task"
        onClose={() => setCreating(false)}
        onStarted={(m) => { setCreating(false); setOpen(m.id) }} />}
    </Box>
  )
}
