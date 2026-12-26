import { IconButton, Tooltip, alpha } from '@mui/material'
import SmartToyOutlinedIcon from '@mui/icons-material/SmartToyOutlined'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type AgenticSession } from '../lib/api'
import { useAuth } from '../lib/auth'
import { push, useOrdersDialog } from '../lib/route'
import { neon } from '../theme'

/** What one launch icon is scoped to: a whole host, or (with `port`) one
 *  service on it. */
export interface SessionScope {
  project: string
  host: string
  port?: number
  protocol?: string
}

const DEFAULT_PROTOCOL = 'tcp'

function sameScope(s: AgenticSession, scope: SessionScope): boolean {
  if (s.project_code !== scope.project) return false
  if ((s.target ?? '').toLowerCase() !== scope.host.toLowerCase()) return false
  if (scope.port == null) return s.service_id == null
  return s.service_port === scope.port
    && (s.service_protocol ?? DEFAULT_PROTOCOL) === (scope.protocol ?? DEFAULT_PROTOCOL)
}

/** Every project's agentic-testing session list is one query, shared by
 *  every row's icon through the query cache -- a table of a few thousand
 *  rows does not open a few thousand requests to learn which already have
 *  one open. Call it once per table and hand the result to each button. */
export function useAgenticSessionIndex(project: string | null) {
  return useQuery({
    queryKey: ['agentic-sessions', project, 'launch-index'],
    queryFn: () => api.agenticSessions(project),
    refetchInterval: 20000,
    staleTime: 4000,
  })
}

/** The grey robot icon beside the session (chat) icon on Targets, and to
 *  the left of the host column on Services. Grey when no agentic testing
 *  session is open or queued for this scope; lit, and reusing that one
 *  instead of starting a second, when one already is.
 *
 *  `index` is the shared query from `useAgenticSessionIndex` -- read, not
 *  owned, so several buttons on one table see the same in-flight state the
 *  instant one of them starts a session. */
export function SessionLaunchButton({
  scope, label, index,
}: {
  scope: SessionScope
  label: string
  index: ReturnType<typeof useAgenticSessionIndex>
}) {
  const { canWrite, isAdmin } = useAuth()
  const [, setOrders] = useOrdersDialog()
  const qc = useQueryClient()

  const pr = useQuery({
    queryKey: ['project', scope.project],
    queryFn: () => api.project(scope.project),
    staleTime: 15000,
  })

  // Cheap enough to redo every render: a table's index is a few thousand
  // rows at most, and `scope` is a fresh object literal from the caller
  // each time anyway, so memoizing on it would never hit.
  const mine = (index.data ?? []).find((s) => s.open && sameScope(s, scope))

  const start = useMutation({
    mutationFn: () => api.startAgenticSession(scope.project, scope.host, scope.port, scope.protocol),
    onSuccess: (s) => {
      qc.setQueryData(['agentic-sessions', scope.project, 'launch-index'],
        (old: AgenticSession[] | undefined) => [s, ...(old ?? []).filter((o) => o.id !== s.id)])
      void qc.invalidateQueries({ queryKey: ['agentic-sessions'] })
      push({ view: 'sessions', project: null, agenticSession: s.id })
    },
  })

  const agenticOff = pr.data != null && !pr.data.agentic_testing
  const writable = canWrite(scope.project)
  const active = !!mine

  if (agenticOff) {
    const admin = isAdmin(scope.project)
    return (
      <Tooltip title={admin
        ? `Agentic testing is off for ${scope.project} — click to turn it on `
          + 'under Standing Orders'
        : `Agentic testing is off for ${scope.project}; ask a project admin `
          + 'to turn it on under Standing Orders'}>
        <span>
          <IconButton size="small" aria-label={`agentic session for ${label} (off)`}
            disabled={!admin}
            onClick={(e) => { e.stopPropagation(); if (admin) setOrders(true) }}
            sx={{ p: 0.25, flexShrink: 0,
                  color: alpha(neon.muted, 0.35) }}>
            <SmartToyOutlinedIcon sx={{ fontSize: 15 }} />
          </IconButton>
        </span>
      </Tooltip>
    )
  }

  const title = active
    ? `Open the agentic testing session for ${label} (${mine!.status})`
    : writable
      ? `Start an agentic testing session confined to ${label} — it goes `
        + 'through the same approval as an automatic one'
      : 'Only a tester or admin may start an agentic testing session'

  return (
    <Tooltip title={start.error ? (start.error as Error).message : title}>
      <span>
        <IconButton size="small" disabled={!active && (!writable || start.isPending)}
          aria-label={`agentic session for ${label}${active ? ' (open)' : ''}`}
          onClick={(e) => {
            e.stopPropagation()
            if (active) {
              push({ view: 'sessions', project: null, agenticSession: mine!.id })
              return
            }
            start.mutate()
          }}
          sx={{
            p: 0.25, flexShrink: 0,
            color: active ? neon.cyan : alpha(neon.muted, 0.55),
            '&:hover': (active || writable)
              ? { color: neon.cyan, filter: `drop-shadow(0 0 4px ${neon.cyan})` }
              : undefined,
          }}>
          <SmartToyOutlinedIcon sx={{
            fontSize: 15,
            filter: active ? `drop-shadow(0 0 3px ${neon.cyan})` : undefined,
          }} />
        </IconButton>
      </span>
    </Tooltip>
  )
}
