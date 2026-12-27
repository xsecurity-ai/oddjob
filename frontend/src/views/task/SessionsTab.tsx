import type { ReactNode } from 'react'
import { Box, ButtonBase, Tooltip, Typography, alpha } from '@mui/material'
import OversightIcon from '@mui/icons-material/ReceiptLongOutlined'
import { JobStatusIcon } from '../../components/JobStatus'
import type { MissionAgent } from '../../lib/api'
import { neon } from '../../theme'
import { AgentSession, TokenLine } from './AgentSession'
import { OversightSession } from './OversightSession'

const EMPTY = { planner: 'No planner yet.', minion: 'No minions yet.' } as const

function Group({ title, empty, children }: { title: string; empty?: string; children?: ReactNode }) {
  return <Box sx={{ mt: 1.2 }}>
    <Typography component="h3" sx={{ px: 1, fontSize: 11, fontWeight: 700, color: neon.muted }}>{title}</Typography>
    {empty ? <Typography sx={{ px: 1, py: 0.4, fontSize: 12, color: neon.muted }}>{empty}</Typography> : children}
  </Box>
}

function Row({ icon, id, title, selected, onClick }: {
  icon: ReactNode; id?: number | null; title: string; selected: boolean; onClick: () => void
}) {
  return (
    <Tooltip describeChild title={title} placement="right" enterDelay={600}>
      <ButtonBase onClick={onClick} aria-current={selected || undefined} sx={{
        width: '100%', justifyContent: 'flex-start', gap: 0.8, px: 1, py: 0.7, borderRadius: 1,
        textAlign: 'left', border: '1px solid transparent',
        ...(selected ? { background: alpha(neon.cyan, 0.12), borderColor: alpha(neon.cyan, 0.5) } : {}),
        '&:hover, &:focus-visible': { background: alpha(neon.cyan, 0.16) },
      }}>
        {icon}
        {id != null && <Typography component="span" sx={{ fontSize: 11.5, color: neon.muted }}>#{id}</Typography>}
        <Typography component="span" noWrap sx={{ fontSize: 12.5, minWidth: 0 }}>{title}</Typography>
      </ButtonBase>
    </Tooltip>
  )
}

/** Who works on the task, and the session of the one selected. */
export function SessionsTab({ project, mission, agents, now, agent, onAgent, canWrite }: {
  project: string
  mission: number
  agents: MissionAgent[]
  now: number
  /** A job id, `oversight`, or null for the orchestrator. */
  agent: string | null
  onAgent: (agent: string | undefined) => void
  canWrite: boolean
}) {
  const main = agents.find((a) => a.role === 'orchestrator')
  const oversight = agent === 'oversight'
  // An id that is not this task's falls back to the orchestrator.
  const shown = agents.find((a) => String(a.job_id) === agent) ?? main
  const row = (a: MissionAgent, title: string) => (
    <Row key={a.job_id ?? 'main'} icon={<JobStatusIcon status={a.status} />} id={a.job_id} title={title}
      selected={!oversight && a === shown}
      onClick={() => onAgent(a === main ? undefined : String(a.job_id))} />
  )
  const group = (role: 'planner' | 'minion', title: string) => {
    const of = agents.filter((a) => a.role === role)
    return <Group title={of.length > 1 ? `${title} (${of.length})` : title}
      empty={of.length ? undefined : EMPTY[role]}>{of.map((a) => row(a, a.title))}</Group>
  }
  const sum = (k: 'tokens_in' | 'tokens_cached' | 'tokens_out') => agents.reduce((n, a) => n + a[k], 0)
  const pane = { border: `1px solid ${alpha(neon.muted, 0.3)}`, borderRadius: 1, minHeight: 0, minWidth: 0 }

  return (
    <Box sx={{ flex: 1, minHeight: 0, minWidth: 0, display: 'flex', gap: 1,
               flexDirection: { xs: 'column', md: 'row' } }}>
      <Box component="nav" aria-label="Agents" sx={{
        ...pane, width: { xs: '100%', md: 280 }, flexShrink: 0, overflow: 'auto', p: 0.8,
        maxHeight: { xs: 230, md: 'none' } }}>
        <Box sx={{ px: 1 }}>
          <Typography sx={{ fontSize: 11, color: neon.muted }}>Tokens, all agents</Typography>
          <TokenLine used={{ tokens_in: sum('tokens_in'), tokens_cached: sum('tokens_cached'),
                             tokens_out: sum('tokens_out') }} />
        </Box>
        <Group title="Orchestrator">{main && row(main, 'Main agent')}</Group>
        {group('planner', 'Planner')}
        <Group title="Oversight">
          <Row icon={<OversightIcon sx={{ fontSize: 17, color: neon.muted }} />} title="Oversight log"
            selected={oversight} onClick={() => onAgent('oversight')} />
        </Group>
        {group('minion', 'Minions')}
      </Box>
      <Box sx={{ ...pane, flex: 1, display: 'flex', flexDirection: 'column' }}>
        {oversight
          ? <OversightSession project={project} mission={mission} />
          : shown && <AgentSession key={shown.job_id ?? 'main'} project={project} agent={shown}
              now={now} canWrite={canWrite} />}
      </Box>
    </Box>
  )
}
