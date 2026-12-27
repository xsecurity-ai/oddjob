import { useCallback, useState } from 'react'
import { Alert, Box, Button, Tab, Tabs, Tooltip } from '@mui/material'
import RocketIcon from '@mui/icons-material/RocketLaunch'
import { useQuery } from '@tanstack/react-query'
import { NewMissionDialog } from '../components/NewMissionDialog'
import { api, type Mission } from '../lib/api'
import { useAuth } from '../lib/auth'
import { parse, push, useRouteId, useRouteParam } from '../lib/route'
import { TAB_SX } from '../theme'
import { JobQueue } from './JobQueue'
import { TaskList } from './TaskList'
import { TaskPage } from './task/TaskPage'

const setTab = (tab: string | undefined) =>
  push({ ...parse(window.location.pathname, window.location.search), tab })

/** A task from a link that names no project: the task says which. */
function Unplaced({ id, onBack }: { id: number; onBack: () => void }) {
  const { canWrite } = useAuth()
  const task = useQuery({
    queryKey: ['agent-missions', null, 'only', id],
    queryFn: () => api.tasks({ only: id }),
  })
  const project = task.data?.[0]?.project_code
  if (project) {
    return <TaskPage project={project} id={id} canWrite={canWrite(project)} onBack={onBack} />
  }
  return <Box>
    <Button size="small" onClick={onBack}>All tasks</Button>
    {task.error && <Alert severity="error">{task.error.message}</Alert>}
    {task.data && <Alert severity="warning">There is no task {id}, or you may not see it.</Alert>}
  </Box>
}

/** AI -> Tasks: the tasks, one opened from them, and the queue of all AI work. */
export function TasksView({ project }: { project: string | null }) {
  const { canWrite } = useAuth()
  const [open, setOpen] = useRouteId('aitask')
  const queue = useRouteParam('tab') === 'queue'
  const [creating, setCreating] = useState(false)
  const may = !!project && canWrite(project)
  // One across the project at a time; those on a target have their own limit.
  const live = useQuery({
    queryKey: ['agent-missions', project, 'all'],
    queryFn: () => api.missions(project as string, 20),
    enabled: may, refetchInterval: 15000,
  }).data?.some((m) => m.active)
  const openTask = useCallback((t: Mission) => setOpen(t.id), [setOpen])
  const back = () => push({ view: 'aitasks', project })

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {open !== null
        ? project
          ? <TaskPage key={open} project={project} id={open} canWrite={canWrite(project)} onBack={back} />
          : <Unplaced key={open} id={open} onBack={back} />
        : <>
          <Tabs value={queue ? 'queue' : 'tasks'} sx={{ minHeight: 34, flexShrink: 0 }}
            onChange={(_, t: string) => setTab(t === 'queue' ? t : undefined)}>
            <Tab value="tasks" label="Tasks" sx={TAB_SX} />
            <Tab value="queue" label="All AI work" sx={TAB_SX} />
          </Tabs>
          {queue ? <JobQueue project={project} onOpenTask={setOpen} />
            : <TaskList project={project} onOpen={openTask} actions={may && (
              <Tooltip title={live ? 'One task across the project runs at a time' : ''}><span>
                <Button size="small" startIcon={<RocketIcon />} variant="outlined"
                  disabled={live !== false} onClick={() => setCreating(true)}>New task</Button>
              </span></Tooltip>
            )} />}
        </>}
      {creating && project && <NewMissionDialog project={project} title="New task across the project"
        onClose={() => setCreating(false)}
        onStarted={(m) => { setCreating(false); setOpen(m.id) }} />}
    </Box>
  )
}
