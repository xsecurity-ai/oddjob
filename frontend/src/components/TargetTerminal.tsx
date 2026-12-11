/**
 * A jailed terminal on one target, with its session history beside it.
 *
 * The terminal is a login shell on a Ghost's OWN box — our infrastructure,
 * never the target — that the Ghost has caged with an iptables rule so its
 * egress reaches this one host's addresses and nothing else. A terminal
 * opened "to work web01" reaches web01 and no one else, and every byte is
 * recorded to the session transcript AND filed on web01's own timeline, so
 * "what did we do to this box" sits beside "what is open on it".
 *
 * The right column is the point of the two-pane layout: a target accumulates
 * SESSIONS, and all of them are the record. Anyone on the project can read a
 * past one's transcript; an operator can open a fresh one. Which session is
 * showing lives in the URL (`?jail=<target>&session=<id>`), so a link reopens
 * the exact session a teammate was on, not merely the host.
 *
 * Closing the modal does NOT end the session — unlike a plain host shell,
 * these are meant to be revisited, and a transcript you cannot get back to is
 * no record. An open session is ended explicitly, from the panel.
 */
import { Suspense, lazy, useEffect, useRef, useState } from 'react'
import {
  Alert, Box, Button, Chip, CircularProgress, Dialog, DialogContent,
  DialogTitle, Divider, IconButton, Stack, Tooltip, Typography, alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/Add'
import CloseIcon from '@mui/icons-material/Close'
import PlayArrowIcon from '@mui/icons-material/PlayArrow'
import FullscreenIcon from '@mui/icons-material/Fullscreen'
import FullscreenExitIcon from '@mui/icons-material/FullscreenExit'
import TerminalIcon from '@mui/icons-material/Terminal'
import ShieldIcon from '@mui/icons-material/Shield'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type C2Session } from '../lib/api'
import { parse, replace } from '../lib/route'
import { neon } from '../theme'

const LiveTerminal = lazy(() => import('./LiveTerminal')
  .then((m) => ({ default: m.LiveTerminal })))

/** Put `?jail=<target>&session=<id>` in the bar without a history entry.
 *  A `replace`, not a `push`: switching sessions inside one host is not a
 *  page you want Back to walk through, the same call the tabs make. */
function showSession(targetId: number, sessionId: number | null): void {
  const r = parse(window.location.pathname, window.location.search)
  r.jail = targetId
  if (sessionId) r.session = sessionId
  else delete r.session
  replace(r)
}

function stateColor(s: string): string {
  return s === 'open' ? neon.green : s === 'pending' ? neon.yellow : neon.muted
}

export function TargetTerminal({ project, targetId, host, canWrite, onClose }: {
  project: string
  targetId: number
  host: string
  canWrite: boolean
  onClose: () => void
}) {
  const qc = useQueryClient()
  const [session, setSession] = useState<C2Session | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [opening, setOpening] = useState(false)
  // Full-screen is a view preference, not shared state: it stays local
  // rather than in the URL, so a link opens the same session but lets the
  // next person size it themselves.
  const [full, setFull] = useState(false)

  // Every jailed session this target has ever had, newest first. A readonly
  // list, so a project reader sees the history even though only an operator
  // can open or end one. Polled, so a session someone else opens appears.
  const { data: sessions } = useQuery({
    queryKey: ['c2', 'sessions', project, 'jail'],
    queryFn: () => api.c2Sessions(project, 'all', false, 'jail'),
    refetchInterval: 4000,
  })
  const mine = (sessions ?? [])
    .filter((s) => s.target_id === targetId)
    .sort((a, b) => b.id - a.id)

  // What the URL asks to show. Driven entirely by `?session=`: picking one in
  // the panel writes the param, this reads it back, so the bar and the pane
  // never disagree.
  const wantSid = (() => {
    const r = parse(window.location.pathname, window.location.search)
    return r.session ?? null
  })()

  // Open a fresh jailed shell. Admin only (the server enforces it too); the
  // button is hidden otherwise. Writes `?session=` so the new one is shared.
  const openFresh = () => {
    setOpening(true)
    setError(null)
    api.c2OpenTargetShell(project, targetId)
      .then((s) => {
        setSession(s)
        showSession(targetId, s.id)
        void qc.invalidateQueries({ queryKey: ['c2', 'sessions', project] })
      })
      .catch((e: unknown) => setError(e instanceof Error ? e.message
        : 'could not open a jailed terminal on this host'))
      .finally(() => setOpening(false))
  }

  // Resolve what to show whenever the wanted session id changes: load that
  // session's meta, or — with nothing asked and no history — open a fresh one
  // so the modal is useful the moment it appears. A reader with no write
  // access and an empty history sees the "nothing yet" state, not an error.
  const resolved = useRef<number | 'fresh' | null>(null)
  useEffect(() => {
    let dead = false
    if (wantSid) {
      if (resolved.current === wantSid && session?.id === wantSid) return
      resolved.current = wantSid
      api.c2SessionMeta(project, wantSid)
        .then((s) => { if (!dead) { setSession(s); setError(null) } })
        .catch((e: unknown) => { if (!dead) {
          setError(e instanceof Error ? e.message : 'could not load that session')
        } })
      return () => { dead = true }
    }
    // Nothing asked for. Wait for the history to load before deciding, or a
    // host with past sessions opens a needless fresh one in the gap before
    // the list arrives. Once loaded: show the newest, else open one — but
    // only for an operator, and only once.
    if (sessions === undefined) return () => { dead = true }
    if (mine.length > 0) {
      showSession(targetId, mine[0].id)
    } else if (canWrite && resolved.current !== 'fresh') {
      resolved.current = 'fresh'
      openFresh()
    }
    return () => { dead = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wantSid, sessions, mine.length])

  // Poll a pending session until the Ghost opens it, so the banner and chip
  // stop saying "starting". The LiveTerminal's own socket already carries the
  // bytes the moment the shell is up; this is only the surrounding chrome.
  useEffect(() => {
    if (!session || session.state !== 'pending') return
    let dead = false
    const sid = session.id
    const t = setInterval(() => {
      api.c2SessionMeta(project, sid)
        .then((s) => { if (!dead) setSession(s) })
        .catch(() => { /* a transient read; the next tick retries */ })
    }, 1500)
    return () => { dead = true; clearInterval(t) }
  }, [project, session])

  const endSession = (sid: number) => {
    void api.c2Close(project, sid)
      .catch(() => { /* already gone; nothing to do */ })
      .finally(() => {
        void qc.invalidateQueries({ queryKey: ['c2', 'sessions', project] })
        if (session?.id === sid) {
          api.c2SessionMeta(project, sid).then(setSession).catch(() => { /* */ })
        }
      })
  }

  const leash = session?.jail_cidrs ?? null

  return (
    <Dialog open onClose={onClose} maxWidth="xl" fullWidth fullScreen={full}
      slotProps={{ paper: { sx: { height: full ? '100vh' : '84vh',
                          bgcolor: '#07070d',
                          border: `1px solid ${alpha(neon.cyan, 0.3)}` } } }}>
      <DialogTitle sx={{ display: 'flex', alignItems: 'center', gap: 1,
                         fontSize: 14, color: neon.cyan, py: 1.2 }}>
        <TerminalIcon sx={{ fontSize: 18, color: neon.green }} />
        <Box component="span">Terminal — {host}</Box>
        <Tooltip title={leash
          ? `Confined to ${leash.join(', ')} — this shell can reach nothing else`
          : 'Confined by the ghost to this host’s addresses only'}>
          <Chip size="small" icon={<ShieldIcon sx={{ fontSize: 13 }} />}
            label="jailed"
            sx={{ height: 18, fontSize: 9.5, color: neon.green,
                  border: `1px solid ${alpha(neon.green, 0.45)}`,
                  '& .MuiChip-icon': { color: neon.green } }} />
        </Tooltip>
        {session?.agent_name && (
          <Typography sx={{ fontSize: 10, color: neon.muted }}>
            via {session.agent_name}
          </Typography>
        )}
        <Box sx={{ flex: 1 }} />
        <Typography sx={{ fontSize: 10, color: neon.muted, mr: 1 }}>
          recorded to this host’s timeline
        </Typography>
        <Tooltip title={full ? 'Exit full screen' : 'Full screen'}>
          <IconButton size="small" onClick={() => setFull((v) => !v)}>
            {full
              ? <FullscreenExitIcon sx={{ fontSize: 18, color: neon.cyan }} />
              : <FullscreenIcon sx={{ fontSize: 18, color: neon.cyan }} />}
          </IconButton>
        </Tooltip>
        <IconButton size="small" onClick={onClose}>
          <CloseIcon sx={{ fontSize: 18 }} />
        </IconButton>
      </DialogTitle>

      <DialogContent sx={{ display: 'flex', p: 0, minHeight: 0, gap: 0 }}>
        {/* The terminal. */}
        <Stack sx={{ flex: 1, minWidth: 0, minHeight: 0 }}>
          {error && (
            <Alert severity="error" variant="outlined"
              sx={{ m: 2, fontSize: 12 }}>{error}</Alert>
          )}
          {/* An ended session keeps its transcript below, but is not a live
              shell. When it ended on the idle timeout we do NOT reopen on our
              own -- a caged terminal to a client's host is reopened
              deliberately, by the operator clicking Continue, which opens a
              fresh one on this same host. */}
          {session && session.state === 'closed' && (
            <Stack direction="row" spacing={1.5}
              sx={{ alignItems: 'center', px: 2, py: 1,
                    bgcolor: alpha(neon.yellow, 0.08),
                    borderBottom: `1px solid ${alpha(neon.yellow, 0.3)}` }}>
              <Typography sx={{ fontSize: 12, color: neon.yellow, flex: 1 }}>
                {session.probe_note?.startsWith('idle')
                  ? 'This terminal closed after 5 minutes idle.'
                  : 'This session has ended.'}{' '}
                <Box component="span" sx={{ color: neon.muted }}>
                  The transcript below is the record.
                </Box>
              </Typography>
              {canWrite && (
                <Button size="small" variant="outlined" disabled={opening}
                  startIcon={<PlayArrowIcon sx={{ fontSize: 15 }} />}
                  onClick={openFresh}
                  sx={{ fontSize: 11, color: neon.green,
                        borderColor: alpha(neon.green, 0.5),
                        '&:hover': { borderColor: neon.green,
                          bgcolor: alpha(neon.green, 0.08) } }}>
                  Continue
                </Button>
              )}
            </Stack>
          )}
          {!session && !error && (
            <Stack sx={{ flex: 1, alignItems: 'center',
                         justifyContent: 'center', gap: 1.5, color: neon.muted }}>
              {opening || canWrite ? (
                <>
                  <CircularProgress size={22} sx={{ color: neon.green }} />
                  <Typography sx={{ fontSize: 12 }}>
                    opening a jailed terminal on {host}…
                  </Typography>
                </>
              ) : (
                <Typography sx={{ fontSize: 12, maxWidth: 320,
                                  textAlign: 'center' }}>
                  No sessions on this host yet, and opening one needs write
                  access. Past sessions, when there are any, show here.
                </Typography>
              )}
            </Stack>
          )}
          {session && (
            <Suspense fallback={(
              <Stack sx={{ flex: 1, alignItems: 'center',
                           justifyContent: 'center', color: neon.muted }}>
                <CircularProgress size={22} sx={{ color: neon.green }} />
              </Stack>
            )}>
              {/* Keyed on the session id so switching sessions tears the old
                  terminal down and builds a fresh one on the new socket,
                  rather than writing the new session's bytes into the old
                  screen. */}
              <LiveTerminal key={session.id} project={project}
                session={session} />
            </Suspense>
          )}
        </Stack>

        <Divider orientation="vertical" flexItem
          sx={{ borderColor: alpha(neon.purple, 0.22) }} />

        {/* Sessions. */}
        <Stack sx={{ width: 248, flexShrink: 0, minHeight: 0,
                     bgcolor: alpha('#000', 0.25) }}>
          <Stack direction="row" spacing={1} sx={{ alignItems: 'center',
            px: 1.5, py: 1,
            borderBottom: `1px solid ${alpha(neon.purple, 0.2)}` }}>
            <Typography sx={{ fontSize: 11, color: neon.muted, flex: 1 }}>
              sessions
            </Typography>
            {canWrite && (
              <Tooltip title="Open a new jailed terminal on this host">
                <span>
                  <Button size="small" startIcon={<AddIcon sx={{ fontSize: 15 }} />}
                    disabled={opening} onClick={openFresh}
                    sx={{ fontSize: 10, color: neon.green, minWidth: 0,
                          '&:hover': { bgcolor: alpha(neon.green, 0.08) } }}>
                    new
                  </Button>
                </span>
              </Tooltip>
            )}
          </Stack>

          <Box sx={{ flex: 1, overflowY: 'auto', minHeight: 0 }}>
            {mine.length === 0 && (
              <Typography sx={{ fontSize: 11, color: neon.muted, p: 1.5 }}>
                No sessions yet.
              </Typography>
            )}
            {mine.map((s) => {
              const active = session?.id === s.id
              return (
                <Box key={s.id}
                  onClick={() => showSession(targetId, s.id)}
                  sx={{ px: 1.5, py: 1, cursor: 'pointer',
                        borderBottom: `1px solid ${alpha(neon.purple, 0.1)}`,
                        bgcolor: active ? alpha(neon.cyan, 0.1) : 'transparent',
                        borderLeft: `2px solid ${active ? neon.cyan
                          : 'transparent'}`,
                        '&:hover': { bgcolor: alpha(neon.cyan, 0.06) } }}>
                  <Stack direction="row" spacing={1}
                    sx={{ alignItems: 'center' }}>
                    <Typography sx={{ fontSize: 11.5, color: neon.text,
                                      flex: 1 }}>
                      session {s.id}
                    </Typography>
                    <Chip size="small" label={s.state}
                      sx={{ height: 15, fontSize: 8.5,
                            color: stateColor(s.state),
                            border: `1px solid ${alpha(
                              stateColor(s.state), 0.4)}` }} />
                  </Stack>
                  <Typography sx={{ fontSize: 9.5, color: neon.muted, mt: 0.3 }}>
                    {s.agent_name ?? 'ghost'}
                    {s.opened_at
                      ? ` · ${new Date(s.opened_at).toLocaleString()}`
                      : ''}
                  </Typography>
                  {canWrite && (s.state === 'open' || s.state === 'pending') && (
                    <Button size="small"
                      onClick={(e) => { e.stopPropagation(); endSession(s.id) }}
                      sx={{ fontSize: 9, color: neon.muted, minWidth: 0,
                            p: 0, mt: 0.3,
                            '&:hover': { color: neon.pink } }}>
                      end session
                    </Button>
                  )}
                </Box>
              )
            })}
          </Box>
        </Stack>
      </DialogContent>
    </Dialog>
  )
}
