import { useMemo, useState, type ReactNode } from 'react'
import { Alert, Box, Button, Link, Stack, Tab, Tabs, Tooltip, Typography, alpha } from '@mui/material'
import BackIcon from '@mui/icons-material/ArrowBack'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { JobStatus } from '../../components/JobStatus'
import { JOB_ENDED } from '../../lib/jobStatus'
import { QuestionBox } from '../../components/QuestionBox'
import { MarkdownView } from '../../components/reportMarkdown'
import { VulnModal } from '../../components/VulnModal'
import { api, type MissionDetail } from '../../lib/api'
import { parse, push, useRouteParam } from '../../lib/route'
import { SEVERITY_COLOR } from '../../lib/severity'
import { neon, TAB_SX } from '../../theme'
import { ApprovalsView } from '../ApprovalsView'
import { LineageView } from '../LineageView'
import { startedBy } from '../TaskList'
import { Clamp } from './Clamp'
import { compact, duration, message, seconds, when } from './format'
import { SessionsTab } from './SessionsTab'
import { Column, FindingsTab, OverviewTab, RetestsTab, TargetsTab } from './TaskTables'

const TABS = ['sessions', 'overview', 'lineage', 'findings', 'retests', 'targets', 'approvals', 'report'] as const
type TabKey = typeof TABS[number]
type Act = 'pause' | 'resume' | 'retry' | 'stop' | 'approve' | 'deny'

/** Change what the address says about the open task. Back undoes it. */
const go = (change: { tab?: string; agent?: string }) =>
  push({ ...parse(window.location.pathname, window.location.search), ...change })

function Card({ label, value, color, muted, title }: {
  label: string; value: ReactNode; color?: string; muted?: boolean; title?: string
}) {
  return (
    <Tooltip describeChild title={title ?? ''}>
      <Box sx={{ px: 1.2, py: 0.6, minWidth: 84, borderRadius: 1,
                 border: `1px solid ${alpha(muted || !color ? neon.muted : color, 0.4)}` }}>
        <Typography component="dt" sx={{ fontSize: 11, color: neon.muted }}>{label}</Typography>
        <Typography component="dd" sx={{ m: 0, fontSize: 14, fontWeight: 700,
          color: muted ? neon.muted : color }}>{value}</Typography>
      </Box>
    </Tooltip>
  )
}

const Other = ({ id, project }: { id: number; project: string }) => (
  <Link component="button" underline="hover" sx={{ font: 'inherit' }}
    onClick={() => push({ view: 'aitasks', project, aitask: id })}>task {id}</Link>)

function Cards({ m, now }: { m: MissionDetail; now: number }) {
  const count = (label: string, n: number, color?: string) =>
    <Card label={label} value={n.toLocaleString()} color={color} muted={n === 0} />
  return (
    <Box component="dl" sx={{ m: 0, display: 'flex', flexWrap: 'wrap', gap: 0.8, flexShrink: 0 }}>
      <Card label="Runtime" value={duration(seconds(m.created_at, m.finished_at, now))} />
      {m.passes > 1 && <Card label="Pass" value={`${m.pass_no} of ${m.passes}`}
        title="Until the last pass, finishing starts the next one, which asks for something different" />}
      <Card label="Turns" value={`${m.turns_used} of ${m.max_turns}`} />
      <Card label="Tokens"
        value={compact(m.tokens_used) + (m.max_tokens ? ` of ${compact(m.max_tokens)}` : '')}
        title={m.tokens_used.toLocaleString()
          + (m.max_tokens ? ` of ${m.max_tokens.toLocaleString()}` : ', no limit')} />
      {count('Targets scanned', m.scanned)}
      {count('Findings', m.findings)}
      {count('Critical', m.critical, SEVERITY_COLOR.critical)}
      {count('High', m.high, SEVERITY_COLOR.high)}
      {count('Waiting on tasks', m.waiting_on)}
      <Card label="Started by" value={startedBy(m)} />
      <Card label={m.finished_at ? 'Finished' : 'Deadline'} value={when(m.finished_at ?? m.deadline)} />
    </Box>
  )
}

/** What became of the target of a task that ended before it did much. */
function untested(m: MissionDetail): string | null {
  if (!m.incomplete) return null
  if (m.next_task) return 'Its target does not count as tested.'
  if (m.retry_of && m.status !== 'stopped') {
    return 'Its target does not count as tested. This was the second try, so there is no other until a '
      + 'new port scan or until somebody starts one.'
  }
  return m.status === 'stopped'
    ? 'Its target does not count as tested; a new task opens once agentic testing can run here again.'
    : 'Its target does not count as tested; the standing order tries it once more.'
}

/** One AI task: how it stands, who works on it, and what came of it. */
export function TaskPage({ project, id, canWrite, onBack }: {
  project: string; id: number; canWrite: boolean; onBack: () => void
}) {
  const qc = useQueryClient()
  const asked = useRouteParam('tab')
  const agent = useRouteParam('agent')
  const tab: TabKey = TABS.find((t) => t === asked) ?? 'sessions'
  const [finding, setFinding] = useState<number | null>(null)
  const mission = useQuery({
    queryKey: ['agent-missions', project, id],
    queryFn: () => api.mission(project, id),
    refetchInterval: (q) => (q.state.data?.active || q.state.data?.writing ? 5000 : 30000),
  })
  const m = mission.data
  const agents = useQuery({
    queryKey: ['agent-missions', project, id, 'agents'],
    queryFn: () => api.missionAgents(project, id),
    refetchInterval: (q) => (q.state.data?.some((a) => !JOB_ENDED.has(a.status)) ? 5000 : 30000),
  })
  const main = agents.data?.[0]
  const jobId = main?.job_id ?? null
  const job = useQuery({
    queryKey: ['jobs', 'one', jobId], queryFn: () => api.job(jobId as number),
    enabled: jobId !== null, refetchInterval: 5000,
  })
  const waiting = useQuery({
    queryKey: ['approvals', 'waiting'], queryFn: () => api.waitingApprovals(), refetchInterval: 5000,
  })
  const questions = useQuery({
    queryKey: ['approvals', 'questions', project, id], queryFn: () => api.questions(project, id),
    refetchInterval: 5000,
  })
  const act = useMutation({
    mutationFn: async (what: Act) => {
      if (what === 'stop') await api.stopMission(project, id)
      else if (what === 'approve' || what === 'deny') await api.decideApproval(project, start!.id, what)
      else await api.jobAction(jobId as number, what)
    },
    onSettled: () => Promise.all([
      qc.invalidateQueries({ queryKey: ['agent-missions', project] }),
      qc.invalidateQueries({ queryKey: ['jobs'] }),
      qc.invalidateQueries({ queryKey: ['approvals'] }),
    ]),
  })
  const threadKey = (agents.data ?? []).map((a) => a.thread).filter((t) => t !== null).join()
  const threads = useMemo(() => (threadKey ? threadKey.split(',').map(Number) : []), [threadKey])

  const asks = (waiting.data ?? []).filter((a) => a.task_id === id)
  const held = asks.length
  const start = asks.find((a) => a.tool_name === 'start_agentic_session' && a.can_decide)
  const live = !!main && !JOB_ENDED.has(main.status)
  const failed = mission.error ?? agents.error ?? questions.error ?? act.error
  const now = Math.max(mission.dataUpdatedAt, agents.dataUpdatedAt)
  const button = (what: Act, label: string) => (
    <Button size="small" variant="outlined" color={what === 'stop' || what === 'deny' ? 'error' : 'primary'}
      disabled={act.isPending} onClick={() => act.mutate(what)}>{label}</Button>
  )
  const label: Record<TabKey, string> = {
    sessions: 'Sessions', overview: 'Overview', lineage: 'Lineage',
    findings: `Findings (${m?.findings ?? 0})`, retests: 'Retests', targets: 'Targets',
    approvals: held ? `Approvals (${held})` : 'Approvals', report: 'Report',
  }

  return (
    <Box sx={{ flex: 1, minHeight: 0, minWidth: 0, overflow: 'auto', px: 0.5,
               display: 'flex', flexDirection: 'column', gap: 1 }}>
      <Stack direction="row" spacing={1} useFlexGap sx={{ alignItems: 'center', flexWrap: 'wrap', flexShrink: 0 }}>
        <Button size="small" startIcon={<BackIcon />} onClick={onBack}>All tasks</Button>
        {main && <JobStatus status={main.status} />}
        <Typography sx={{ fontSize: 12.5, color: neon.muted, flex: 1, minWidth: 160 }}>
          {m?.reason ?? job.data?.waiting_for}</Typography>
        {held > 0 && !start && <Button size="small" variant="outlined" color="warning"
          onClick={() => go({ tab: 'approvals' })}>{held} waiting for approval</Button>}
        {canWrite && m?.active && live && jobId !== null && job.data
          && (job.data.paused_by ? button('resume', 'Resume') : button('pause', 'Pause'))}
        {canWrite && m?.open && button('stop', 'Stop')}
        {canWrite && jobId !== null && (main?.status === 'failed' || main?.status === 'cancelled')
          && button('retry', 'Retry')}
      </Stack>
      {failed && <Alert severity="error" sx={{ flexShrink: 0 }}>{message(failed)}</Alert>}
      {start && <Alert severity="warning" sx={{ flexShrink: 0 }}
        action={<Stack direction="row" spacing={0.5}>{button('approve', 'Approve')}{button('deny', 'Deny')}</Stack>}>
        It starts when somebody approves it.</Alert>}
      {m?.last_error && m.open && <Alert severity="warning" sx={{ flexShrink: 0 }}>
        Last error, {when(m.last_error_at)}: {m.last_error}</Alert>}
      {m && <>
        {m.kind === 'session' && <Typography component="div" sx={{ fontSize: 12.5, flexShrink: 0 }}>
          {m.target ? <Link component="button" underline="hover" sx={{ font: 'inherit' }}
            onClick={() => push({ view: 'targets', project, host: m.target! })}>{m.scope}</Link> : m.scope}
          {m.queue_place ? ` · number ${m.queue_place} in line` : ''}
          {m.retry_of && <>{' · second try, after '}<Other id={m.retry_of} project={project} /></>}
          {m.next_task && <>{' · followed by '}<Other id={m.next_task} project={project} /></>}
          {untested(m) && <Box component="span" sx={{ color: neon.muted }}> · {untested(m)}</Box>}
        </Typography>}
        <Box component="h1" sx={{ m: 0, fontSize: 15, fontWeight: 600, flexShrink: 0 }}>
          <Clamp text={m.goal} lines={2} over={260} />
        </Box>
        <Cards m={m} now={now} />
        {questions.data?.map((q) => <QuestionBox key={q.id} q={q} />)}
        <Tabs value={tab} variant="scrollable" scrollButtons="auto" allowScrollButtonsMobile
          onChange={(_, t: TabKey) => go({ tab: t === 'sessions' ? undefined : t })}
          sx={{ minHeight: 34, flexShrink: 0 }}>
          {TABS.map((t) => <Tab key={t} value={t} label={label[t]} sx={TAB_SX} />)}
        </Tabs>
        <Box sx={{ flex: '1 0 auto', height: 0, minHeight: { xs: 620, md: 340 }, minWidth: 0,
                   display: 'flex', flexDirection: 'column' }}>
          {tab === 'sessions' && agents.data && <SessionsTab project={project} mission={id}
            agents={agents.data} now={now} agent={agent} canWrite={canWrite}
            onAgent={(a) => go({ agent: a })} />}
          {tab === 'overview' && <OverviewTab project={project} m={m} job={job.data} />}
          {tab === 'lineage' && threads.length > 0 && <Column>
            <LineageView project={project} threads={threads} /></Column>}
          {tab === 'findings' && <FindingsTab project={project} m={m} onOpen={setFinding} />}
          {tab === 'retests' && <RetestsTab project={project} id={id} onOpen={setFinding} />}
          {tab === 'targets' && <TargetsTab project={project} id={id} />}
          {tab === 'approvals' && <Column><ApprovalsView task={{ project, id }} /></Column>}
          {tab === 'report' && <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto' }}>
            {m.report ? <MarkdownView markdown={m.report} options={{ inertLinks: true }} />
              : <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
                  {m.open ? 'It writes its report when it finishes.' : 'It ended without a report.'}
                </Typography>}
            {m.passes > 1 && m.pass_log.map((p, i) => (
              <Box key={i} component="section" sx={{ mt: 2 }}>
                <Typography component="h3" sx={{ fontSize: 13, fontWeight: 700 }}>
                  Pass {p.n} of {m.passes}, {when(p.at)}{p.counted ? '' : ' (nothing new, so not counted)'}
                </Typography>
                <MarkdownView markdown={p.summary} options={{ inertLinks: true }} fontSize={12.5} />
              </Box>
            ))}
          </Box>}
        </Box>
      </>}
      {finding !== null && <VulnModal id={finding} onClose={() => setFinding(null)}
        onHost={(p, host) => push({ view: 'targets', project: p, host })} />}
    </Box>
  )
}
