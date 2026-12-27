import { useState } from 'react'
import {
  Alert, Box, CircularProgress, IconButton, Stack, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import SendIcon from '@mui/icons-material/Send'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { TurnBlock, type ChatTurn } from '../../components/AgentTurns'
import { JobStatus } from '../../components/JobStatus'
import { JOB_ENDED } from '../../lib/jobStatus'
import { MarkdownView } from '../../components/reportMarkdown'
import { api, type MissionAgent } from '../../lib/api'
import { neon } from '../../theme'
import { Clamp } from './Clamp'
import { Follow } from './Follow'
import { compact, duration, message, seconds } from './format'

const NAME = { orchestrator: 'Main agent', planner: 'Planner', minion: 'Minion' }

type Used = Pick<MissionAgent, 'tokens_in' | 'tokens_cached' | 'tokens_out'>

export function TokenLine({ used }: { used: Used }) {
  const parts = [['in', used.tokens_in], ['cache', used.tokens_cached], ['out', used.tokens_out]] as const
  return (
    <Tooltip describeChild title={parts.map(([k, n]) => `${n.toLocaleString()} ${k}`).join(', ')}>
      <Typography component="span" sx={{ fontSize: 12.5, whiteSpace: 'nowrap' }}>
        {parts.map(([k, n], i) => <span key={k}>
          {i > 0 && ' · '}<b>{compact(n)}</b> <Box component="span" sx={{ color: neon.muted }}>{k}</Box>
        </span>)}
      </Typography>
    </Tooltip>
  )
}

const draw = (t: ChatTurn) => (t.role === 'agent'
  ? <Box sx={{ '& p': { fontSize: 'inherit' } }}>
      <MarkdownView markdown={t.text} options={{ inertLinks: true }} fontSize={12.5} /></Box>
  : <Clamp text={t.text} lines={8} over={900} />)

/** One agent's conversation, and the box to write to it: a note while it
 *  works, a chat turn once it has ended. */
export function AgentSession({ project, agent, now, canWrite }: {
  project: string
  agent: MissionAgent
  now: number
  canWrite: boolean
}) {
  const qc = useQueryClient()
  const [input, setInput] = useState('')
  const live = !JOB_ENDED.has(agent.status)
  const { thread, job_id: jobId } = agent
  const session = useQuery({
    // Under the chat's own prefix, so a message sent there refreshes this.
    queryKey: ['agent-session', project, thread, 'task'],
    queryFn: () => api.agentSession(project, thread ?? undefined),
    enabled: thread !== null,
    refetchInterval: live ? 5000 : 30000,
  })
  const job = useQuery({
    queryKey: ['jobs', 'one', jobId], queryFn: () => api.job(jobId as number),
    enabled: live && jobId !== null, refetchInterval: 5000,
  })
  const send = useMutation({
    mutationFn: async (text: string) => {
      if (live) await api.steerJob(jobId as number, text)
      else await api.agentChat(project, text, [], thread ?? undefined)
    },
    onSuccess: () => setInput(''),
    onSettled: () => Promise.all([
      qc.invalidateQueries({ queryKey: ['jobs', 'one', jobId] }),
      qc.invalidateQueries({ queryKey: ['agent-session', project, thread] }),
      qc.invalidateQueries({ queryKey: ['agent-missions', project] }),
    ]),
  })
  const turns = (session.data?.turns ?? []).map((t): ChatTurn & { id: number } => ({
    id: t.id, role: t.role === 'user' ? 'user' : 'agent', text: t.text, steps: t.steps,
    author: t.role === 'user' ? t.author : null, at: t.at,
  }))
  const unread = live ? job.data?.steer : null
  const asking = send.isPending && !live ? send.variables : null
  const failed = session.error ?? send.error

  // Why there is nothing to write in, when there is not.
  const closed = live
    ? (jobId === null ? 'It takes notes once it is in the queue.' : null)
    : (thread === null ? 'It has no conversation to continue.' : null)
  const submit = () => { const t = input.trim(); if (t && !send.isPending) send.mutate(t) }

  return <>
    <Stack direction="row" spacing={1.5} useFlexGap sx={{
      px: 1.5, py: 1, alignItems: 'center', flexWrap: 'wrap',
      borderBottom: `1px solid ${alpha(neon.muted, 0.3)}` }}>
      <Typography component="h2" noWrap title={agent.title} sx={{ fontWeight: 700, fontSize: 14, minWidth: 0 }}>
        {NAME[agent.role]}{agent.role !== 'orchestrator' && `: ${agent.title}`}
      </Typography>
      <JobStatus status={agent.status} />
      <TokenLine used={agent} />
      {agent.started_at && <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
        {duration(seconds(agent.started_at, agent.finished_at, now))}</Typography>}
      {agent.role !== 'orchestrator' && agent.reason && live && <Typography sx={{ fontSize: 12, color: neon.muted, width: '100%' }}>
        {agent.reason}</Typography>}
    </Stack>
    <Follow mark={`${turns.length}:${unread ?? ''}:${asking ?? ''}`}>
      {session.isLoading && <CircularProgress size={16} sx={{ mt: 1.5 }} />}
      {!turns.length && !session.isLoading && !session.error && (
        <Typography sx={{ mt: 1.5, fontSize: 12.5, color: neon.muted }}>
          {thread === null ? 'It has no conversation of its own.' : 'No turn has finished yet.'}
        </Typography>
      )}
      {turns.map((t) => <TurnBlock key={t.id} t={t} render={draw} />)}
      {unread && <Box sx={{ opacity: 0.85 }}>
        <TurnBlock t={{ role: 'user', text: unread }} render={draw} />
        <Typography sx={{ fontSize: 11, color: neon.muted, textAlign: 'right' }}>Sent, read at the next turn</Typography>
      </Box>}
      {asking && <>
        <TurnBlock t={{ role: 'user', text: asking }} render={draw} />
        <Stack direction="row" spacing={1} sx={{ mt: 1.5, alignItems: 'center' }}>
          <CircularProgress size={13} />
          <Typography sx={{ fontSize: 11.5, color: neon.muted }}>Answering…</Typography>
        </Stack>
      </>}
    </Follow>
    {failed && <Alert severity="error">{message(failed)}</Alert>}
    {canWrite && <Box sx={{ p: 1.2, borderTop: `1px solid ${alpha(neon.muted, 0.3)}` }}>
      {closed ? <Typography sx={{ fontSize: 12.5, color: neon.muted }}>{closed}</Typography> : (
        <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-end' }}>
          <TextField fullWidth size="small" multiline maxRows={6} value={input} disabled={send.isPending}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); submit() }
            }}
            placeholder={live ? 'Write a note. It is read at the next turn.'
              : 'It has ended. Ask about what it did.'}
            slotProps={{ htmlInput: { 'aria-label': live ? 'Note to the agent' : 'Message',
                                      maxLength: live ? 4000 : undefined, style: { fontSize: 12.5 } } }} />
          <IconButton size="small" aria-label="Send" onClick={submit}
            disabled={!input.trim() || send.isPending} sx={{ mb: 0.3, color: neon.cyan }}>
            <SendIcon sx={{ fontSize: 19 }} />
          </IconButton>
        </Stack>
      )}
    </Box>}
  </>
}
