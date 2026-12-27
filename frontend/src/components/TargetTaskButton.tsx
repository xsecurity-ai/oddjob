import { lazy, Suspense, useState } from 'react'
import { IconButton, Tooltip, alpha } from '@mui/material'
import SmartToyOutlinedIcon from '@mui/icons-material/SmartToyOutlined'
import { useQuery } from '@tanstack/react-query'
import { api, type Mission } from '../lib/api'
import { useAuth } from '../lib/auth'
import { push, useOrdersDialog } from '../lib/route'
import { neon } from '../theme'
import { JOB_ENDED, JOB_STATUS } from '../lib/jobStatus'
import type { TaskScope } from './TargetTaskDialog'

// The robot is on pages of the first load; its dialog need not be.
const TargetTaskDialog = lazy(() => import('./TargetTaskDialog').then((m) => ({ default: m.TargetTaskDialog })))

const OPEN = (Object.keys(JOB_STATUS) as Mission['state'][]).filter((s) => !JOB_ENDED.has(s)).join()

function sameScope(t: Mission, scope: TaskScope): boolean {
  if (t.kind !== 'session' || t.project_code !== scope.project) return false
  if ((t.target ?? '').toLowerCase() !== scope.host.toLowerCase()) return false
  if (scope.port == null) return t.service_port == null
  return t.service_port === scope.port
    && (t.service_protocol ?? 'tcp') === (scope.protocol ?? 'tcp')
}

/** The open tasks, one query shared by every row's robot. Call it once per
 *  table and hand the result to each button. */
export function useOpenTasks(project: string | null) {
  return useQuery({
    queryKey: ['agent-missions', project, 'open'],
    queryFn: () => api.tasks({ project, state: OPEN }),
    refetchInterval: 20000,
    staleTime: 4000,
  })
}

/** The robot beside a target or a service. Grey, it starts a task confined to
 *  that; lit, it opens the one already open there. */
export function TargetTaskButton({ scope, label, open }: {
  scope: TaskScope
  label: string
  open: ReturnType<typeof useOpenTasks>
}) {
  const { canWrite, isAdmin } = useAuth()
  const [, setOrders] = useOrdersDialog()
  const [asking, setAsking] = useState(false)
  const pr = useQuery({
    queryKey: ['project', scope.project],
    queryFn: () => api.project(scope.project),
    staleTime: 15000,
  })
  const mine = (open.data ?? []).find((t) => t.open && sameScope(t, scope))
  const go = (id: number) => push({ view: 'aitasks', project: scope.project, aitask: id })
  const off = pr.data != null && !pr.data.agentic_testing && !mine
  const admin = isAdmin(scope.project)
  const may = off ? admin : !!mine || canWrite(scope.project)
  const title = off
    ? `Agentic testing is off for ${scope.project}; `
      + (admin ? 'click to turn it on under Standing Orders'
        : 'ask a project admin to turn it on under Standing Orders')
    : mine ? `Open the AI task on ${label} (${JOB_STATUS[mine.state].toLowerCase()})`
      : may ? `Start an AI task on ${label}` : 'Starting an AI task needs the user role'

  return <>
    <Tooltip title={title}>
      <span>
        <IconButton size="small" disabled={!may}
          aria-label={`AI task on ${label}${mine ? ' (open)' : off ? ' (off)' : ''}`}
          onClick={(e) => {
            e.stopPropagation()
            if (off) setOrders(true)
            else if (mine) go(mine.id)
            else setAsking(true)
          }}
          sx={{
            p: 0.25, flexShrink: 0,
            color: mine ? neon.cyan : alpha(neon.muted, off ? 0.35 : 0.55),
            '&:hover': may ? { color: neon.cyan, filter: `drop-shadow(0 0 4px ${neon.cyan})` } : undefined,
          }}>
          <SmartToyOutlinedIcon sx={{
            fontSize: 15, filter: mine ? `drop-shadow(0 0 3px ${neon.cyan})` : undefined,
          }} />
        </IconButton>
      </span>
    </Tooltip>
    {asking && <Suspense fallback={null}><TargetTaskDialog scope={scope} label={label} onClose={() => setAsking(false)}
      onStarted={(id) => { setAsking(false); go(id) }}
      onRefused={() => void open.refetch().then((r) => {
        const now = r.data?.find((t) => t.open && sameScope(t, scope))
        if (now) { setAsking(false); go(now.id) }
      })} /></Suspense>}
  </>
}
