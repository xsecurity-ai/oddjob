import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert, Box, Button, Chip, CircularProgress, Collapse, IconButton, List,
  ListItemButton, ListItemText, Stack, Tab, Tabs, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import CloseIcon from '@mui/icons-material/Close'
import SendIcon from '@mui/icons-material/Send'
import BuildIcon from '@mui/icons-material/BuildCircle'
import AddIcon from '@mui/icons-material/Add'
import { lazy, Suspense } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type AgentSessionBrief, type AgentStatus,
         type AgentStep } from '../lib/api'
import { ApprovalsPanel } from './ApprovalsPanel'
import { MissionBar } from './MissionBar'
import { neon, TAB_SX } from '../theme'

// Lazy: the usage table pulls in DataTable (and the table stack), and
// this file is in the first-load bundle -- see test/bundle.check.mjs.
// The call-log is opened far less often than the chat, so it stays its
// own chunk, fetched only when the Usage tab is first chosen.
const AgentUsagePanel = lazy(() =>
  import('./AgentUsagePanel').then((m) => ({ default: m.AgentUsagePanel })))

/**
 * A chat about the open engagement, on a page of its own.
 *
 * **The transcript belongs to the ENGAGEMENT, not to this browser.**
 * It used to live here, on the reasoning that it was already in front
 * of the person who owns it. What that missed is that an engagement is
 * worked by several people: "what have we already asked" is a fact
 * about the engagement, and two testers asking the same question — or
 * an answer lost when a tab closes — costs more than the extra store.
 * So the thread is loaded from the server and everyone with a role on
 * the project reads the same one.
 *
 * **The TAB STRIP is the engagement's too.** It lists the project's
 * open threads, not this browser's tabs, for exactly the reason the
 * transcript moved to the server: a question a colleague left running
 * an hour ago should be one you can pick up, not one you cannot see.
 * The consequence is deliberate and is stated in the UI — closing a
 * tab closes that thread for everyone on the project. It is closed,
 * never deleted; what was asked during an engagement is part of the
 * engagement.
 *
 * Switching project lands on THAT project's threads, or none.
 * Carrying a conversation across would feed the agent the wrong
 * context and put two clients' data in one scroll-back.
 *
 * **Every open thread stays mounted**, hidden rather than unmounted,
 * which is what makes a tab switch free: the half-typed question, the
 * scroll position and a question still in flight all belong to their
 * own `AgentThread` and survive both switching tabs and popping the
 * window out. Unmounting the inactive ones would save a little memory
 * and throw away a draft, which is the wrong trade for six threads.
 *
 * A credential is never in it: the one tool that returns one has its
 * result replaced before the turn is stored. See routers/agent.py.
 *
 * Tool calls are shown, not hidden. An agent that says "I found three
 * criticals" is only worth anything if you can see which query it ran.
 */

interface Turn {
  role: 'user' | 'agent'
  text: string
  steps?: AgentStep[]
  error?: string
  /** Who asked, when it was not you. Only set for turns loaded from
   *  the shared thread — the point of sharing it is knowing which of
   *  you already asked. */
  author?: string | null
}

/** Widest the conversation is allowed to get when popped out.
 *
 *  Full screen is for reading a long answer with its tool output open,
 *  not for a 2560px line of prose: past roughly 90 characters the eye
 *  loses the start of the next line. The window grows; the column does
 *  not. */
const READING_WIDTH = 920
const ALL_PROJECTS = '*'

/** The chat page: the conversations listed down the left, the open one
 *  beside them. The threads are the engagement's and live on the server. */
export function AgentView({ project, shown = true }: {
  project: string | null
  /** False while the page is kept mounted behind another view. */
  shown?: boolean
}) {
  const qc = useQueryClient()
  // Nothing refreshes the conversation list while it is out of sight, and a
  // colleague may have opened or closed one.
  useEffect(() => {
    if (!shown) return
    void qc.invalidateQueries({ queryKey: ['agent-sessions', project] })
    void qc.invalidateQueries({ queryKey: ['agent-session', project] })
  }, [shown, project, qc])
  const status = useQuery({
    queryKey: ['agent-status', project],
    queryFn: () => api.agentStatus(project ?? ALL_PROJECTS),
  })
  // Chat and its spend, side by side: the Usage tab is the call-log of
  // every model call this engagement's agent made. A tab, not a second
  // window -- it reads the same project the chat does.
  const [tab, setTab] = useState<'chat' | 'usage'>('chat')
  // `flex: 1`, not `height: 100%`. App renders a view as a child of a
  // column flex container that is itself sized by the window, so a
  // percentage height here resolves against an auto-height parent and
  // the composer slides off the bottom with no scrollbar to reach the
  // transcript. Same shape, and the same failure, as DataTable's --
  // see CLAUDE.md.
  return (
    <Stack sx={{ flex: 1, minHeight: 0 }}>
      <ProviderLine s={status.data} />
      <Tabs value={tab} onChange={(_, v) => setTab(v as 'chat' | 'usage')}
            sx={{ ...TAB_SX, minHeight: 36,
                  borderBottom: `1px solid ${alpha(neon.purple, 0.18)}` }}>
        <Tab value="chat" label="Chat" sx={{ minHeight: 36 }} />
        <Tab value="usage" label="Usage" sx={{ minHeight: 36 }} />
      </Tabs>
      <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
        {/* Hidden, not unmounted: drafts and questions in flight live in it. */}
        <Box sx={{ flex: 1, minHeight: 0, flexDirection: 'column',
                   display: tab === 'chat' ? 'flex' : 'none' }}>
          <AgentConversations project={project} s={status.data} />
        </Box>
        {tab === 'usage' && <Suspense fallback={
              <Box sx={{ flex: 1, display: 'flex', alignItems: 'center',
                         justifyContent: 'center', p: 4 }}>
                <CircularProgress size={22} sx={{ color: neon.cyan }} />
              </Box>
            }>
              <AgentUsagePanel project={project} />
            </Suspense>}
      </Box>
    </Stack>
  )
}

/** The provider, model and tool count. Shown in both places, because
 *  "read-only" and "13 tools" are what an answer has to be read
 *  against and they are not worth guessing at. */
function ProviderLine({ s }: { s: AgentStatus | undefined }) {
  if (!s) return null
  const canCreate = s.tools.includes('create_project')
  const access = s.allow_writes ? 'can write' : canCreate ? 'can create projects' : 'read-only'
  return (
    <Stack
      direction="row"
      spacing={0.8}
      useFlexGap
      sx={{
        alignItems: "center",
        flexWrap: "wrap",
        px: 1.5,
        py: 0.8,
        borderBottom: `1px solid ${alpha(neon.purple, 0.18)}`
      }}>
      <Chip size="small" label={s.provider} sx={tag(neon.cyan)} />
      <Chip size="small" label={s.model} sx={tag(neon.purple)} />
      {s.endpoint
        ? <Tooltip title={`The Oddjob server calls ${s.endpoint}`}>
            <Chip size="small" label="local" sx={tag(neon.yellow)} />
          </Tooltip>
        : <Chip size="small" label={`creds: ${s.source}`} sx={tag(neon.muted)} />}
      {/* The kind matters: an OAuth token from `claude setup-token`
          and an API key go on different headers. */}
      <Chip size="small" label={s.token_kind} sx={tag(
        s.token_kind === 'not set' ? neon.red : neon.green)} />
      <Chip size="small" label={access}
            sx={tag(s.allow_writes || canCreate ? neon.orange : neon.muted)} />
      <Tooltip title={s.tools.join(', ')}>
        <Chip size="small" label={`${s.tools.length} tools`} sx={tag(neon.green)} />
      </Tooltip>
    </Stack>
  )
}

/**
 * The tab strip and every open thread under it.
 *
 * Shared by the docked panel and the pop-out window, which is the
 * point: both are reading the ENGAGEMENT's threads off the server, so
 * two windows on two screens are two views of one conversation rather
 * than two conversations.
 */
function AgentConversations({ project, s }: {
  project: string | null
  s: AgentStatus | undefined
}) {
  const qc = useQueryClient()
  const [search, setSearch] = useState('')
  const [active, setActive] = useState<number | null>(null)
  /** The project's first question is being asked. Its thread stays until the
   *  answer is back, though the server lists the conversation before that. */
  const [opening, setOpening] = useState(false)
  /** The thread being renamed, and what is in the box. Null is "not
   *  renaming" — distinct from an empty draft, which is somebody
   *  clearing the name back to its number. */
  const [editing, setEditing] = useState<{ id: number; text: string } | null>(null)

  // The engagement's open threads, not this tab's. Keyed on the
  // project so switching lands on that project's conversations rather
  // than carrying one client's into another's view.
  const sessions = useQuery({
    queryKey: ['agent-sessions', project],
    queryFn: () => api.agentSessions(project!),
    enabled: !!project,
  })
  const list = useMemo<AgentSessionBrief[]>(
    () => sessions.data ?? [], [sessions.data])

  const fresh = useMutation({
    mutationFn: () => api.newAgentSession(project!, false),
    onSuccess: (sess) => {
      // Alongside, not instead of: `close_current=false`. A second
      // question is a second thread, and the one already open may be
      // somebody else's.
      qc.setQueryData(['agent-session', project, sess.id], sess)
      void qc.invalidateQueries({ queryKey: ['agent-sessions', project] })
      setActive(sess.id)
      // A search would filter the new, unnamed chat out of its own list.
      setSearch('')
    },
  })

  const shut = useMutation({
    mutationFn: (id: number) => api.closeAgentSession(project!, id),
    onSuccess: (brief) => {
      qc.removeQueries({ queryKey: ['agent-session', project, brief.id] })
      void qc.invalidateQueries({ queryKey: ['agent-sessions', project] })
      // Null rather than a guess at the neighbour: the effect below
      // settles on whichever thread the refreshed list puts first.
      setActive((cur) => (cur === brief.id ? null : cur))
    },
  })

  const rename = useMutation({
    mutationFn: (v: { id: number; title: string }) =>
      api.renameAgentSession(project!, v.id, v.title),
    // Invalidate rather than patch the row in place: the name is the
    // engagement's, like the thread, so the list is the thing that
    // settles it for everyone.
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['agent-sessions', project] })
    },
  })

  const commitRename = () => {
    if (!editing) return
    const t = list.find((x) => x.id === editing.id)
    // Unchanged is not a write. A double-click that turned out to be
    // a mis-click should leave no trace on a thread other people are
    // reading.
    if (t && editing.text.trim() !== (t.title ?? '')) {
      rename.mutate({ id: editing.id, title: editing.text.trim() })
    }
    setEditing(null)
  }

  // A stale selection must not survive a project change even for the
  // moment before the new list lands — an id from one engagement can
  // never address a thread in another.
  useEffect(() => { setActive(null); setEditing(null); setOpening(false) }, [project])

  // Keep the selection on a thread that still exists. Newest first,
  // so a panel opened cold lands on the most recent conversation.
  useEffect(() => {
    if (!list.length) { setActive((cur) => (cur === null ? cur : null)); return }
    setActive((cur) => (cur !== null && list.some((s_) => s_.id === cur)
                        ? cur : opening ? null : list[0].id))
  }, [list, opening])

  const configured = !!s?.configured

  const shown = list.filter((t) =>
    threadLabel(t).toLowerCase().includes(search.trim().toLowerCase()))

  return (
    <Box sx={{ flex: 1, minHeight: 0, display: 'flex',
               flexDirection: { xs: 'column', sm: 'row' } }}>
      {project && (
        <Stack sx={{ width: { xs: '100%', sm: 260 }, maxHeight: { xs: 180, sm: 'none' },
                     flexShrink: 0, minHeight: 0,
                     borderRight: { sm: `1px solid ${alpha(neon.cyan, 0.2)}` },
                     borderBottom: { xs: `1px solid ${alpha(neon.cyan, 0.2)}`, sm: 'none' } }}>
          <Stack spacing={1} sx={{ p: 1 }}>
            <Button size="small" variant="outlined" startIcon={<AddIcon />}
              disabled={fresh.isPending} onClick={() => fresh.mutate()}>
              New chat
            </Button>
            <TextField size="small" placeholder="Search chats" value={search}
              onChange={(e) => setSearch(e.target.value)} />
          </Stack>
          <List dense sx={{ flex: 1, minHeight: 0, overflow: 'auto', py: 0 }}
            aria-label="Conversations">
            {shown.map((t) => (
              <ListItemButton key={t.id} selected={t.id === active}
                onClick={() => setActive(t.id)}
                onDoubleClick={() => setEditing({ id: t.id, text: t.title ?? '' })}
                sx={{ gap: 1 }}>
                {editing?.id === t.id ? (
                  <TextField autoFocus fullWidth variant="standard" value={editing.text}
                    placeholder={`Session ${t.ordinal || ''}`.trim()}
                    onChange={(e) => setEditing({ id: t.id, text: e.target.value })}
                    onClick={(e) => e.stopPropagation()}
                    // Selecting a word must not restart the rename.
                    onDoubleClick={(e) => e.stopPropagation()}
                    onBlur={commitRename}
                    onKeyDown={(e) => {
                      e.stopPropagation()
                      if (e.key === 'Enter') { e.preventDefault(); commitRename() }
                      // Escape abandons it: blur-to-save with no way out
                      // would make changing your mind a write.
                      if (e.key === 'Escape') { e.preventDefault(); setEditing(null) }
                    }} />
                ) : (
                  <Tooltip title={threadTooltip(t)} placement="right">
                    <ListItemText primary={threadLabel(t)}
                      secondary={t.at ? new Date(t.at).toLocaleString() : null}
                      slotProps={{ primary: { noWrap: true, sx: { fontSize: 12.5 } },
                                   secondary: { noWrap: true, sx: { fontSize: 10.5 } } }} />
                  </Tooltip>
                )}
                <Tooltip title="Close this conversation. It closes for everyone on
                                the engagement, and it is kept, not deleted.">
                  <Box component="span" role="button" aria-label="Close thread"
                    onClick={(e) => { e.stopPropagation(); shut.mutate(t.id) }}
                    sx={{ display: 'flex', color: alpha(neon.muted, 0.8),
                          '&:hover': { color: neon.pink } }}>
                    <CloseIcon sx={{ fontSize: 13 }} />
                  </Box>
                </Tooltip>
              </ListItemButton>
            ))}
          </List>
        </Stack>
      )}
      <Box sx={{ flex: 1, minWidth: 0, minHeight: 0, display: 'flex',
                 flexDirection: 'column' }}>
      {project && (
        <MissionBar project={project} thread={active} configured={configured}
          onOpen={(id) => {
            setSearch('')
            // Someone else's mission may not be listed yet, and a thread
            // that is not in the list cannot be selected.
            void qc.refetchQueries({ queryKey: ['agent-sessions', project] })
              .then(() => setActive(id))
          }} />
      )}
      {/* The approval gate: a thread's held actions and its turbo
          switch, above the chat that triggered them (feat-03). */}
      {project && (
        <ApprovalsPanel project={project}
          thread={list.find((t) => t.id === active)?.id ?? null}
          turbo={!!list.find((t) => t.id === active)?.turbo} />
      )}

      {/* body — one per open thread, only one of them visible */}
      {!project && (
        <AgentThread key="all-projects" project={ALL_PROJECTS} thread={null}
          configured={configured} active full
          intro={s?.tools.includes('create_project')
            ? 'Ask the agent to create a new project. To edit an existing project, select it first.'
            : 'Ask about the projects you can read. Project creation requires agent writes to be enabled.'}
          suggestions={s?.tools.includes('create_project') ? ['Create a project named '] : []}
          placeholder="Ask about your projects…" />
      )}
      {s && !s.configured && (
        <Box sx={{ px: 1.5, py: 1.5 }}>
          <Alert severity="warning" variant="outlined" sx={{ fontSize: 12 }}>
            {s.detail}
          </Alert>
        </Box>
      )}
      {project && list.map((t) => (
        <AgentThread key={t.id} project={project} thread={t.id}
          configured={configured} active={t.id === active} full />
      ))}
      {/* Nothing has been asked on this project yet. The thread is
          not created on load — a project with no conversation says
          so rather than being given an empty one — so this stands
          in until the first question opens one. */}
      {project && (opening || !list.length) && (
        <AgentThread key={`first-${project}`} project={project} thread={null}
          configured={configured} active={active === null} full
          onAsk={() => setOpening(true)}
          onOpened={(id) => {
            void qc.invalidateQueries({ queryKey: ['agent-sessions', project] })
            void qc.invalidateQueries({ queryKey: ['agent-session', project, id] })
            setActive((cur) => cur ?? id)
            setOpening(false)
          }} />
      )}
      </Box>
    </Box>
  )
}

/** What the tab says.
 *
 *  The title is whatever somebody named it, or failing that the first
 *  question asked, trimmed by the server. A thread with neither falls
 *  back to its NUMBER — the ordinal, which counts closed threads too,
 *  so "Session 3" means one conversation for the life of the
 *  engagement rather than whichever is third today.
 *
 *  `'New thread'` was the old fallback and it was the same string for
 *  every unused tab, which is the one case a label has to distinguish:
 *  three of them side by side said nothing at all. */
function threadLabel(t: AgentSessionBrief): string {
  return (t.title || '').trim() || (t.ordinal ? `Session ${t.ordinal}` : 'New thread')
}

function threadTooltip(t: AgentSessionBrief): string {
  const who = t.opened_by ? `opened by ${t.opened_by}` : 'opened by someone since removed'
  const n = t.turn_count === 1 ? '1 message' : `${t.turn_count} messages`
  return `${threadLabel(t)} — ${who}, ${n}. `
       + 'Double-click the name to rename it, for everyone on the engagement.'
}

/**
 * One conversation.
 *
 * Mounted for every open thread and hidden when it is not the one in
 * front of you, which is what carries a draft, a scroll position and a
 * question still in flight across a tab switch. A question asked here
 * goes to THIS thread by id: the server's "newest open thread" default
 * is the right answer for a client with no tab strip and the wrong one
 * for a client that has three of them open.
 */
export function AgentThread({ project, thread, configured, active, full, onOpened, onAsk,
                              intro, suggestions, placeholder }: {
  project: string
  /** Null before the project has any thread at all; the first question
   *  opens one server-side and reports its id back. */
  thread: number | null
  configured: boolean
  active: boolean
  full: boolean
  onOpened?: (id: number) => void
  onAsk?: () => void
  /** What an empty thread says, and the questions it offers. A
   *  target's session is about one machine, and "what are the
   *  critical findings" is the wrong first question for it. */
  intro?: string
  suggestions?: string[]
  placeholder?: string
}) {
  const qc = useQueryClient()
  const [turns, setTurns] = useState<Turn[]>([])
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  /** A transcript refetched mid-question would drop the question on screen. */
  const asking = useRef(false)
  const endRef = useRef<HTMLDivElement>(null)
  const shared = project !== ALL_PROJECTS

  const data = useQuery({
    queryKey: ['agent-session', project, thread],
    queryFn: () => api.agentSession(project, thread ?? undefined),
    enabled: shared,
  })
  // The same query MissionBar polls; shared by its key.
  const missions = useQuery({
    queryKey: ['agent-missions', project],
    queryFn: () => api.missions(project),
    enabled: shared,
  })
  const mission = missions.data?.find((m) => m.thread === thread)
  const driven = !!mission?.writing
  const progress = mission ? `${mission.status}:${mission.last_turn_at}` : ''
  useEffect(() => {
    if (progress) void qc.invalidateQueries({ queryKey: ['agent-session', project, thread] })
  }, [progress, project, thread, qc])

  useEffect(() => {
    if (!shared || asking.current) return
    const t = data.data
    if (!t) { setTurns([]); return }
    setTurns(t.turns.map((x) => ({
      role: x.role === 'user' ? 'user' as const : 'agent' as const,
      text: x.text,
      steps: x.steps,
      author: x.role === 'user' ? x.author : null,
    })))
  }, [data.data, shared])

  // Only the visible thread scrolls: `scrollIntoView` on a hidden one
  // does nothing anyway, and `active` is in the deps so the tab you
  // switch TO lands on its last message rather than wherever the
  // re-layout left it.
  useEffect(() => {
    if (active) endRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [turns, busy, active])

  const send = async () => {
    const msg = input.trim()
    if (!msg || busy) return
    setInput('')
    setTurns((t) => [...t, { role: 'user', text: msg }])
    setBusy(true)
    asking.current = true
    onAsk?.()
    try {
      // Project threads are server-owned. All-projects chat is local
      // to the panel, so send its previous text turns for follow-ups.
      const history = shared ? [] : turns.filter((t) => !t.error).map((t) => ({
        role: t.role === 'user' ? 'user' : 'assistant', content: t.text,
      }))
      const r = await api.agentChat(project, msg, history, thread ?? undefined)
      setTurns((t) => [...t, { role: 'agent', text: r.text, steps: r.steps }])
      if (shared) void qc.invalidateQueries({ queryKey: ['agent-session', project, thread] })
      // The first question on a project opens the thread server-side,
      // and the reply is the only place its id appears. Without this
      // the strip would not know a conversation had started.
      if (thread === null && r.session_id) onOpened?.(r.session_id)
    } catch (e) {
      setTurns((t) => [...t, { role: 'agent', text: '',
                               error: e instanceof Error ? e.message : String(e) }])
    } finally { asking.current = false; setBusy(false) }
  }

  // The column, not the window. See READING_WIDTH.
  const column = full
    ? { maxWidth: READING_WIDTH, mx: 'auto', width: '100%' }
    : {}

  return (
    <Stack
      // Which thread this is, in the markup. One conversation looks
      // exactly like another once it is hidden, and "is the inactive
      // one still mounted" is the question both the render test and a
      // person with the inspector open are actually asking.
      data-thread={thread ?? 'new'}
      sx={{
        // Hidden, not unmounted: see the panel's docstring. `flex: 1`
        // only applies to the visible one, or several of them would
        // each claim a share of a column they are not in.
        display: active ? 'flex' : 'none',
        flex: active ? 1 : 0, minHeight: 0,
      }}>
      <Box sx={{ flex: 1, overflow: 'auto', px: 1.5, py: 1.5 }}>
        <Box sx={column}>
          {configured && turns.length === 0 && (
            <Box sx={{ color: alpha(neon.muted, 0.9), fontSize: 12.5, lineHeight: 1.7 }}>
              <Typography sx={{ fontSize: 12.5, mb: 1 }}>
                {intro ?? 'Ask about this engagement. The agent reads the '
                  + 'data through tools — it knows nothing else about it.'}
              </Typography>
              {(suggestions ?? ['What are the critical findings?',
                'Which open ports could not be identified?',
                'Summarise what we know about the compromised hosts.',
                'Suggest subdomains worth trying under the main domain.',
              ]).map((q) => (
                <Box key={q} onClick={() => setInput(q)} sx={{
                  mt: 0.8, px: 1.2, py: 0.8, borderRadius: 1, cursor: 'pointer',
                  border: `1px solid ${alpha(neon.purple, 0.3)}`,
                  '&:hover': { borderColor: neon.cyan, color: neon.cyan },
                }}>{q}</Box>
              ))}
            </Box>
          )}

          {turns.map((t, i) => <TurnBlock key={i} t={t} />)}
          {busy && (
            <Stack
              direction="row"
              spacing={1}
              sx={{
                alignItems: "center",
                mt: 1.5
              }}>
              <CircularProgress size={13} sx={{ color: neon.cyan }} />
              <Typography sx={{ fontSize: 11.5, color: neon.cyan }}>thinking…</Typography>
            </Stack>
          )}
          <div ref={endRef} />
        </Box>
      </Box>

      {/* composer */}
      <Box sx={{ p: 1.2, borderTop: `1px solid ${alpha(neon.cyan, 0.25)}` }}>
        <Stack direction="row" spacing={1} sx={{
          alignItems: "flex-end", ...column
        }}>
          <TextField
            fullWidth size="small" multiline maxRows={full ? 14 : 6} value={input}
            disabled={!configured || busy || driven}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              // Enter sends; Shift+Enter is a newline. A chat box that
              // needs a mouse to send is a chat box nobody uses.
              if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); void send() }
            }}
            placeholder={driven
              ? 'A mission is writing this chat. Stop it, or ask in another one.'
              : configured
              ? (placeholder ?? 'Ask about this engagement…')
              : 'No agent token configured'}
            slotProps={{ htmlInput: { style: { fontSize: 12.5 } } }} />
          <IconButton size="small" onClick={() => { void send() }}
            disabled={!input.trim() || busy || !configured || driven}
            sx={{ mb: 0.3, color: neon.cyan,
                  '&.Mui-disabled': { color: alpha(neon.muted, 0.35) } }}>
            <SendIcon sx={{ fontSize: 19 }} />
          </IconButton>
        </Stack>
      </Box>
    </Stack>
  )
}

function TurnBlock({ t }: { t: Turn }) {
  if (t.role === 'user') {
    return (
      <Box sx={{
        mt: 1.5, ml: 4, p: 1.2, borderRadius: 1.5,
        background: alpha(neon.pink, 0.1),
        border: `1px solid ${alpha(neon.pink, 0.35)}`,
        fontSize: 12.5, whiteSpace: 'pre-wrap', color: neon.text,
      }}>
        {/* Who asked, when it was not you. The point of a shared
            thread is knowing which of you already asked. */}
        {t.author && (
          <Typography component="span" sx={{
            display: 'block', fontSize: 10, letterSpacing: '0.08em',
            color: alpha(neon.pink, 0.8), mb: 0.4,
          }}>{t.author}</Typography>
        )}
        {t.text}
      </Box>
    )
  }
  return (
    <Box sx={{ mt: 1.5, mr: 2 }}>
      {t.steps?.filter((s) => s.kind === 'tool').map((s, i) => (
        <ToolCall key={i} step={s} />
      ))}
      {t.error
        ? <Alert severity="error" variant="outlined" sx={{ fontSize: 11.5 }}>{t.error}</Alert>
        : <Box sx={{ p: 1.2, borderRadius: 1.5,
                     background: alpha(neon.cyan, 0.06),
                     border: `1px solid ${alpha(neon.cyan, 0.28)}`,
                     fontSize: 12.5, lineHeight: 1.65, whiteSpace: 'pre-wrap',
                     color: neon.text }}>
            {t.text || '(no answer)'}
          </Box>}
    </Box>
  )
}

function ToolCall({ step }: { step: AgentStep }) {
  const [open, setOpen] = useState(false)
  return (
    <Box sx={{ mb: 0.6 }}>
      <Stack
        direction="row"
        spacing={0.6}
        onClick={() => setOpen(!open)}
        sx={{
          alignItems: "center",
          cursor: 'pointer',
          color: alpha(neon.green, 0.9),
          '&:hover': { color: neon.green }
        }}>
        <BuildIcon sx={{ fontSize: 13 }} />
        <Typography sx={{ fontSize: 10.5, fontFamily: `'Share Tech Mono', monospace` }}>
          {step.tool}({Object.entries(step.args || {})
            .map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(', ')})
        </Typography>
      </Stack>
      <Collapse in={open} unmountOnExit>
        <Box sx={{
          mt: 0.4, p: 1, borderRadius: 1, maxHeight: 260, overflow: 'auto',
          background: alpha(neon.bgDeep, 0.8),
          border: `1px solid ${alpha(neon.green, 0.22)}`,
          fontFamily: `'Share Tech Mono', monospace`, fontSize: 10.5,
          whiteSpace: 'pre-wrap', wordBreak: 'break-all',
          color: alpha(neon.text, 0.85),
        }}>{step.result}</Box>
      </Collapse>
    </Box>
  );
}

const tag = (c: string) => ({
  height: 17, fontSize: 9.5, bgcolor: alpha(c, 0.14), color: c,
  border: `1px solid ${alpha(c, 0.4)}`,
})
