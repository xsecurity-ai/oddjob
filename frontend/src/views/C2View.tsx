/**
 * Shell sessions a Ghost caught, and a terminal to use one.
 *
 * **Active by default**, because the question on opening this page is
 * almost always "what can I type at right now". Closed and lost
 * sessions are one tick away and are never deleted: what was done on
 * a host is part of the engagement record, and it is the part that
 * otherwise lives in somebody's terminal scrollback and then is gone.
 *
 * Every keystroke sent and every byte returned is stored against the
 * target. That is the whole reason to run a shell through here rather
 * than through netcat on a laptop.
 */
import { Suspense, lazy, useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions,
  Autocomplete, DialogContent, DialogTitle, IconButton, Menu, MenuItem,
  Stack, Switch, Tab,
  Tabs, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/Add'
import DeleteIcon from '@mui/icons-material/DeleteOutlined'
import EditIcon from '@mui/icons-material/EditOutlined'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { sortedStrings } from '../lib/sortOptions'
import {
  api, type C2Exchange, type C2Listener, type C2Session, type GhostAgent,
} from '../lib/api'
import { useAuth } from '../lib/auth'
import { useOptimistic } from '../lib/useOptimistic'
import { DataTable } from '../components/DataTable'
import { PortPicker } from '../components/PortPicker'
import type { ColumnDef } from '../lib/columns'
import { neon, glow, blink, TAB_SX, themed } from '../theme'
import { render } from '../lib/terminal'
// The terminal emulator is 288 KB of the bundle and is needed only
// once a shell is actually attached. This page's job is mostly the
// session LIST; opening one is a deliberate second step, and the
// chunk arrives then.
const LiveTerminal = lazy(() => import('../components/LiveTerminal')
  .then((m) => ({ default: m.LiveTerminal })))
import { key, readingSession, useUnseenSessions } from '../lib/c2unseen'
import { useExpand, useRouteParam, useTab } from '../lib/route'

/** The tabs this view renders. */
const C2_TABS = ['live', 'ended', 'listeners'] as const

/** How often an open session re-reads its tail. A shell is
 *  interactive and SSE carries the nudge, but a poll is what makes it
 *  correct when a nudge is missed. */
const POLL_MS = 1500

const STATE_COLOR: Record<string, string> = themed(() => ({
  open: neon.green,
  lost: neon.yellow,
  closed: neon.muted,
}))

/** "AT&T Enterprises, LLC · San Antonio, US" — who the far end is.
 *
 *  The organisation FIRST, because that is what separates a payload
 *  calling home from the internet knocking on an open 443. A city
 *  is interesting; "Google LLC" versus "AT&T" is the answer. */
function whose(s: C2Session): string | null {
  const g = s.peer_geo
  if (!g) return null
  const where = [g.city, g.country].filter(Boolean).join(', ')
  return [g.org, where].filter(Boolean).join(' · ') || null
}

/** What a session is called. The label if somebody named one, else
 *  the host, else the address it called from — never a bare id, which
 *  tells an operator nothing about which box they are on. */
function title(s: C2Session): string {
  return s.label || s.host || s.peer || `session ${s.id}`
}

export function C2View({ project }: { project: string | null }) {
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  // Three: what can be typed at now, what is kept for the record,
  // and the listeners. The first question on opening this page is
  // almost always the first one, so it leads.
  // Tabs and the open session both live in the URL: a pasted link
  // names its tab, and `?expand=<id>` names the session to read. The
  // id is validated against the rows below -- an id that no longer
  // exists means "nothing chosen", which is what the effect already
  // does for a fresh load.
  const [tab, setTab] = useTab(C2_TABS, 'live', useRouteParam('tab'))
  const [expand, setExpand] = useExpand(useRouteParam('expand'))
  // Scanners hidden by default. A listener open to the internet
  // catches them faster than it catches payloads, and each one
  // files a session.
  const [showScans, setShowScans] = useState(false)
  const [setup, setSetup] = useState(false)
  // Held here rather than in the session list: the list opens it
  // from a context menu and the terminal from a button, and a
  // right-click-only affordance is one nobody finds.
  const [editing, setEditing] = useState<C2Session | null>(null)
  const [note, setNote] = useState<string | null>(null)

  const sessions = useQuery({
    queryKey: ['c2-sessions', project, tab, showScans],
    // `reverse` only: this view is the caught callbacks. Operator
    // terminals (host/jail) are worked from the Ghosts and Targets
    // pages, not listed here where they would read as implants.
    queryFn: () => api.c2Sessions(
      project as string, tab === 'ended' ? 'ended' : 'live', showScans,
      'reverse'),
    enabled: !!project && tab !== 'listeners',
    refetchInterval: POLL_MS * 4,
  })
  const rows = useMemo(() => sessions.data ?? [], [sessions.data])

  // Keep the selection on a session that still exists, and land on
  // the newest when nothing is chosen. The URL names it as a string;
  // an id no row carries means "nothing chosen", which is what a
  // pasted link to a session since closed should do rather than hold
  // a number the table does not have.
  const open = expand !== null && rows.some((r) => String(r.id) === expand)
    ? Number(expand) : null
  const setOpen = (id: number | null) => setExpand(id === null ? null : String(id))

  // Having a session on screen is reading it, so it stops
  // blinking; leaving the page means whatever it says next is
  // unread again and the nav item picks it up. Above the early
  // return below, like every other hook here.
  useEffect(() => {
    if (!project) return
    readingSession(project, open)
    return () => readingSession(project, null)
  }, [project, open])

  if (!project) {
    return (
      <Box sx={{ p: 2 }}>
        <Alert severity="info" variant="outlined" sx={{ fontSize: 12.5 }}>
          Choose an engagement in the header. A shell belongs to one
          project and cannot be borrowed by another.
        </Alert>
      </Box>
    )
  }

  const chosen = rows.find((r) => r.id === open) ?? null

  return (
    <Stack sx={{ flex: 1, minHeight: 0 }}>
      <Stack direction="row" spacing={1.5}
        sx={{ alignItems: 'center', px: 2, py: 1.2,
              borderBottom: `1px solid ${alpha(neon.cyan, 0.22)}` }}>
        <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 12,
                          letterSpacing: '0.16em', color: neon.cyan,
                          textShadow: glow(neon.cyan, 0.5) }}>C2</Typography>
        <Chip size="small" label={project} sx={{
          height: 18, fontSize: 10, bgcolor: alpha(neon.pink, 0.14),
          color: neon.pink, border: `1px solid ${alpha(neon.pink, 0.45)}` }} />
        <Tabs value={tab} onChange={(_e, v) => setTab(v)}
          sx={{ minHeight: 34 }}>
          <Tab value="live" label="Live" sx={TAB_SX} />
          <Tab value="ended" label="Old" sx={TAB_SX} />
          {/* Its own tab, not a panel beside the terminal: "which
              ghost is listening on which port" is a question asked
              while nothing has called back yet, which is exactly
              when the Sessions list is empty. */}
          <Tab value="listeners" label="Listeners" sx={TAB_SX} />
        </Tabs>
        <Box sx={{ flex: 1 }} />
        {tab !== 'listeners' && (
          <Tooltip title="Peers that answered with an HTTP request, a TLS
                          handshake or an SSH banner — somebody scanning the
                          port rather than a payload calling home. They are
                          never deleted, only hidden.">
            <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center' }}>
              <Typography sx={{ fontSize: 11.5, color: neon.muted }}>
                show scans
              </Typography>
              <Switch size="small" checked={showScans}
                onChange={(e) => setShowScans(e.target.checked)} />
            </Stack>
          </Tooltip>
        )}
        {canWrite(project) && (
          <Button size="small" variant="outlined" startIcon={<AddIcon />}
            onClick={() => setSetup(true)}
            sx={{ color: neon.green, borderColor: alpha(neon.green, 0.5) }}>
            Set up a listener
          </Button>
        )}
      </Stack>

      {tab !== 'listeners' ? (
        <Stack direction="row" sx={{ flex: 1, minHeight: 0 }}>
          <SessionList rows={rows} loading={sessions.isLoading}
            error={sessions.error as Error | null} project={project}
            tab={tab} open={open} onOpen={setOpen}
          onEdit={setEditing} />
          {chosen
            ? <Terminal key={chosen.id} project={project} session={chosen}
                onEdit={() => setEditing(chosen)}
                onChanged={() => void qc.invalidateQueries(
                  { queryKey: ['c2-sessions', project] })} />
            : (
              <Box sx={{ flex: 1, p: 3 }}>
                <Typography sx={{ fontSize: 12.5, color: neon.muted,
                                  lineHeight: 1.8 }}>
                  Nothing selected. A Ghost holding a listener files one
                  here the moment something calls back, and goes straight
                  back to listening — so a shell that dies and a payload
                  that retries give you a second session rather than
                  silence.
                </Typography>
              </Box>
            )}
        </Stack>
      ) : (
        <ListenersTab project={project} />
      )}

      {setup && (
        <SetupListenerDialog project={project}
          onClose={() => setSetup(false)} />
      )}
      {editing && (
        <EditSessionDialog project={project} row={editing}
          onDone={(msg) => { setEditing(null); if (msg) setNote(msg) }} />
      )}
      {note && (
        <Alert severity="success" variant="outlined"
          sx={{ m: 1.5, fontSize: 12 }} onClose={() => setNote(null)}>
          {note}
        </Alert>
      )}
    </Stack>
  )
}

// ------------------------------------------------------------ listeners

const STATE_WORDS: Record<string, string> = {
  bound: 'listening',
  failed: 'did not bind',
  pending: 'waiting for the ghost',
}

/** Which Ghost is holding which port.
 *
 *  The column that matters is `state`, and it has three values
 *  because there are three answers. `pending` is not a quiet failure:
 *  the Ghost has not reported, which happens for a few seconds after
 *  every change and indefinitely while it is offline. Collapsing that
 *  into a red cross would send somebody to debug a port that is fine.
 */
function ListenersTab({ project }: { project: string }) {
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  const rows = useQuery({
    queryKey: ['c2-listeners', project],
    queryFn: () => api.c2Listeners(project),
    refetchInterval: 5000,
  })
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['c2-listeners', project] })
  }
  // Optimistic (`lib/optimistic.ts`): the switch moves on the click;
  // a refusal puts it back and the app-wide alert says which port.
  // The answer carries only `enabled`, which is copied into the row;
  // the bind state (`state`) is the ghost's to report, so the refresh
  // after it is what shows whether the port actually bound.
  const opt = useOptimistic()
  const lkey = (id: number) => `c2:${project}:listener:${id}:enabled`
  const toggle = (l: C2Listener) => {
    const on = !l.enabled
    void opt.run({
      key: lkey(l.id), next: on,
      label: `${on ? 'enable' : 'disable'} the listener on ${l.agent_name ?? 'its ghost'}:${l.port}`,
      send: () => api.c2PatchListener(project, l.id, { enabled: on }),
      reconcile: (r) => r.enabled,
      onSuccess: (r) => qc.setQueryData<C2Listener[]>(['c2-listeners', project],
        (rows) => rows?.map((x) => (x.id === l.id ? { ...x, enabled: r.enabled } : x))),
      onSettled: refresh,
    })
  }
  const remove = useMutation({
    mutationFn: (l: C2Listener) => api.c2DeleteListener(project, l.id),
    onSuccess: refresh,
  })

  const columns: ColumnDef<C2Listener>[] = [
    { field: 'agent_name', headerName: 'Ghost', flex: 1, minWidth: 140,
      renderCell: (p) => (
        <Stack direction="row" spacing={0.7} sx={{ alignItems: 'center' }}>
          <Tooltip title={p.row.agent_online
            ? 'This server is holding its shell tunnel.'
            : 'No shell tunnel to this ghost right now. Its ports may '
              + 'well be bound; nothing it catches can reach us until '
              + 'the tunnel is back.'}>
            <Box sx={{ width: 7, height: 7, borderRadius: '50%',
                       flexShrink: 0,
                       bgcolor: p.row.agent_online ? neon.green : neon.muted,
                       boxShadow: p.row.agent_online
                         ? glow(neon.green, 0.8) : undefined }} />
          </Tooltip>
          <Box>{p.row.agent_name ?? '—'}</Box>
        </Stack>
      ) },
    // What a payload is pointed at. Both, because which one an
    // operator needs depends on the target: an address always
    // works, a name survives the address changing and is what a
    // filtering proxy is likelier to allow.
    { field: 'agent_name_public', headerName: 'Calls back to', flex: 1,
      minWidth: 180,
      valueGetter: (_v, row) => row.agent_name_public ?? row.agent_ip ?? '',
      renderCell: (p) => {
        const name = p.row.agent_name_public
        const ip = p.row.agent_ip
        if (!name && !ip) {
          return (
            <Tooltip title="This ghost has not reported its public
                            address yet. It does so when it registers.">
              <Box sx={{ color: neon.muted }}>—</Box>
            </Tooltip>
          )
        }
        return (
          <Tooltip title={name
            ? `${name} — resolved from ${ip} by a public resolver, not `
              + `the ghost's own, so it is what the client sees.`
            : (p.row.agent_name_note
               ?? 'No public name for this address.')}>
            <Box sx={{ fontFamily: `'Share Tech Mono', monospace`,
                       fontSize: 11.5, overflow: 'hidden',
                       textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {name || ip}
              {name && ip && (
                <Box component="span" sx={{ color: neon.muted, ml: 0.8 }}>
                  {ip}
                </Box>
              )}
            </Box>
          </Tooltip>
        )
      } },
    { field: 'protocol', headerName: 'Proto', width: 80,
      type: 'singleSelect', valueOptions: ['tcp', 'udp'] },
    { field: 'port', headerName: 'Port', width: 90, type: 'number' },
    { field: 'state', headerName: 'State', width: 190,
      type: 'singleSelect', valueOptions: ['bound', 'failed', 'pending'],
      renderCell: (p) => {
        const color = p.row.state === 'bound' ? neon.green
          : p.row.state === 'failed' ? neon.red : neon.muted
        return (
          <Tooltip title={p.row.state_detail
            ?? (p.row.state === 'pending'
              ? 'Configured here; the ghost picks it up on its next '
                + 'heartbeat and says whether it bound.'
              : '')}>
            <Box sx={{ color: color }}>
              {p.row.enabled
                ? STATE_WORDS[p.row.state] ?? p.row.state
                : 'off'}
              {p.row.state === 'failed' && p.row.state_detail
                ? ` — ${p.row.state_detail}` : ''}
            </Box>
          </Tooltip>
        )
      } },
    // Whether the listener has ever done its job. A port bound for a
    // week with nothing on it is worth noticing.
    { field: 'sessions', headerName: 'Shells', width: 90, type: 'number' },
    { field: 'note', headerName: 'Note', flex: 1, minWidth: 120,
      valueGetter: (v) => v ?? '' },
    { field: 'actions', headerName: '', width: 96, sortable: false,
      filterable: false,
      renderCell: (p) => {
        if (!canWrite(project)) return null
        return (
          <Stack direction="row" spacing={0.3}>
            <Tooltip title={p.row.enabled
              ? 'Stop holding this port. The row stays, so it can be '
                + 'switched back on.'
              : 'Hold this port again.'}>
              <Switch size="small" checked={opt.value(lkey(p.row.id), p.row.enabled)}
                onChange={() => toggle({
                  ...p.row, enabled: opt.value(lkey(p.row.id), p.row.enabled) })} />
            </Tooltip>
            <Tooltip title="Remove it. The shells it caught are kept —
                            they are evidence about a host, not about
                            the configuration that caught them.">
              <IconButton size="small" onClick={() => remove.mutate(p.row)}>
                <DeleteIcon sx={{ fontSize: 15, color: neon.muted }} />
              </IconButton>
            </Tooltip>
          </Stack>
        )
      } },
  ]

  return (
    // `display: flex` AND a real height, because DataTable sizes
    // itself with `flex: 1; min-height: 0; overflow: hidden` and all
    // of that needs a flex parent that has one. `minHeight: 0` is
    // not a height -- it is what lets a flex child shrink -- so it
    // is here as well as, not instead of, `height: '100%'`. In a
    // plain block parent the table silently loses its last rows.
    // See test/table.scroll.check.mjs and the DataTable check in
    // test/logic.test.ts.
    <Box sx={{ flex: 1, height: '100%', minHeight: 0, display: 'flex',
               flexDirection: 'column', p: 1.5 }}>
      <DataTable
        rows={rows.data ?? []}
        columns={columns}
        loading={rows.isLoading}
        error={rows.error as Error | null}
        tableId="c2-listeners"
        initialSort={{ field: 'port', sort: 'asc' }}
        note={'A listener is a port a ghost holds open so a payload has '
              + 'somewhere to call back to. The ghost picks changes up on '
              + 'its next heartbeat, so a new one reads “waiting for the '
              + 'ghost” for a few seconds.'} />
    </Box>
  )
}

/** Opening ports on a ghost.
 *
 *  Several at once and both protocols, because an operator setting
 *  up a catch opens the handful of ports a client's egress is likely
 *  to allow rather than one, then another.
 */
function SetupListenerDialog({ project, onClose }: {
  project: string
  onClose: () => void
}) {
  const qc = useQueryClient()
  const ghosts = useQuery({
    queryKey: ['ghost-agents', project],
    queryFn: () => api.agents(project),
  })
  const usable = useMemo(
    () => (ghosts.data ?? []).filter((g: GhostAgent) => g.status !== 'disabled'),
    [ghosts.data])
  const [agent, setAgent] = useState<number | ''>('')
  const [tcp, setTcp] = useState<number[]>([])
  const [udp, setUdp] = useState<number[]>([])
  const [note, setNote] = useState('')
  const [said, setSaid] = useState<string[]>([])
  // The ghost the ports would be opened on, for the capability
  // warning below.
  const picked = useMemo(
    () => usable.find((g: GhostAgent) => g.id === agent) ?? null,
    [usable, agent])

  useEffect(() => {
    if (agent === '' && usable.length) setAgent(usable[0].id)
  }, [usable, agent])

  const save = useMutation({
    mutationFn: async () => {
      const refused: string[] = []
      for (const [protocol, ports] of
        [['tcp', tcp], ['udp', udp]] as ['tcp' | 'udp', number[]][]) {
        if (!ports.length) continue
        const r = await api.c2AddListeners(project, {
          agent_id: agent as number, protocol, ports,
          note: note.trim() || undefined,
        })
        refused.push(...r.refused)
      }
      return refused
    },
    onSuccess: (refused) => {
      void qc.invalidateQueries({ queryKey: ['c2-listeners', project] })
      // Closed only when everything landed. A dialog that closes on
      // a partial refusal is a dialog that silently did less than it
      // was asked to.
      if (!refused.length) { onClose(); return }
      setSaid(refused)
    },
  })

  const nothing = !tcp.length && !udp.length

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ color: neon.cyan }}>Set up a listener</DialogTitle>
      <DialogContent>
        <Stack spacing={2.2} sx={{ mt: 0.5 }}>
          <Typography sx={{ fontSize: 12.5, color: neon.muted,
                            lineHeight: 1.7 }}>
            The ghost binds these on its own host and holds them open.
            Anything that calls back lands here as a session, and the
            ghost goes straight back to listening — so a payload that
            retries gives you a second shell rather than silence.
          </Typography>

          {!ghosts.isLoading && !usable.length && (
            <Alert severity="warning" sx={{ fontSize: 12 }}>
              This engagement has no ghost that could hold a port. Deploy
              one from the Ghosts page first — Oddjob itself never
              listens for a callback, because a listener on this server
              is a listener on the thing holding the engagement's data.
            </Alert>
          )}

          <TextField select size="small" label="Ghost" value={agent}
            disabled={!usable.length}
            helperText="Where the port is opened. A ghost is tied to one
                        engagement and cannot be borrowed by another."
            onChange={(e) => setAgent(Number(e.target.value))}>
            {usable.map((g: GhostAgent) => (
              <MenuItem key={g.id} value={g.id}>
                {g.name}{g.status === 'online' ? '' : ` (${g.status})`}
              </MenuItem>
            ))}
          </TextField>

          {picked?.can_bind_privileged === false && (
            // Said BEFORE the port is picked. This failed at bind
            // time with `permission denied`, which names no
            // capability and sent an afternoon in the wrong place.
            <Alert severity="warning" sx={{ fontSize: 12 }}>
              This ghost reports that it cannot bind ports below 1024,
              so 443 and 80 will fail. It was started without
              CAP_NET_BIND_SERVICE — recreate it with
              <Box component="code" sx={{ mx: 0.5 }}>
                --cap-add=NET_BIND_SERVICE
              </Box>
              and the shipped compose file does this already.
            </Alert>
          )}
          <PortPicker label="TCP ports" value={tcp} onChange={setTcp}
            help="A client's egress is usually filtered to browser ports,
                  so a callback on 47000 is refused by their firewall and
                  the test then measures the firewall." />
          <PortPicker label="UDP ports" value={udp} onChange={setUdp}
            help="For a payload that can only reach you over UDP." />

          <TextField size="small" label="Note" value={note}
            helperText="Which payload this is for, for whoever reads it later."
            onChange={(e) => setNote(e.target.value)} />

          {said.length > 0 && (
            <Alert severity="warning" sx={{ fontSize: 12 }}
              onClose={() => setSaid([])}>
              {said.map((w) => <Box key={w}>{w}</Box>)}
            </Alert>
          )}
          {save.error ? (
            <Alert severity="error" sx={{ fontSize: 12 }}>
              {String(save.error)}
            </Alert>
          ) : null}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} sx={{ color: neon.muted }}>Cancel</Button>
        <Button disabled={save.isPending || nothing || agent === ''}
          onClick={() => save.mutate()} sx={{ color: neon.green }}>
          {save.isPending ? 'Asking the ghost…' : 'Open these ports'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

function SessionList({ rows, loading, error, project, tab, open,
                      onOpen, onEdit }: {
  rows: C2Session[]
  loading: boolean
  error: Error | null
  project: string
  tab: 'live' | 'ended'
  open: number | null
  onOpen: (id: number) => void
  onEdit: (row: C2Session) => void
}) {
  // One subscription for the list rather than one per row: the set is
  // the same object for every row and a hook inside `rows.map` would
  // not be a hook at a stable position anyway.
  const unseen = useUnseenSessions()
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  // Where the right-click landed, and on which session. Anchored to
  // the pointer rather than the row so the menu opens where the
  // operator clicked.
  const [menu, setMenu] = useState<
    { x: number; y: number; row: C2Session } | null>(null)
  const [said, setSaid] = useState<string | null>(null)
  // Which dialog the context menu opened, and for which session.

  const kill = useMutation({
    mutationFn: (row: C2Session) => api.c2Close(project, row.id),
    onSuccess: (r) => {
      setMenu(null)
      // Said out loud when the shell could NOT be reached. A quiet
      // success there would have the operator believe they closed
      // something that is still running on a client's machine.
      setSaid(r.terminated ? null : r.note)
      void qc.invalidateQueries({ queryKey: ['c2-sessions', project] })
    },
    onError: (e) => { setMenu(null); setSaid((e as Error).message) },
  })

  return (
    <Stack sx={{ width: 320, flexShrink: 0, minHeight: 0, overflowY: 'auto',
                 borderRight: `1px solid ${alpha(neon.cyan, 0.22)}` }}>
      {loading && (
        <Stack sx={{ alignItems: 'center', py: 3 }}>
          <CircularProgress size={16} sx={{ color: neon.cyan }} />
        </Stack>
      )}
      {error && (
        <Alert severity="error" variant="outlined"
          sx={{ m: 1.5, fontSize: 11.5 }}>{error.message}</Alert>
      )}
      {!loading && !error && !rows.length && (
        <Typography sx={{ p: 2, fontSize: 11.5, color: neon.muted,
                          lineHeight: 1.7 }}>
          {tab === 'live'
            ? 'No live session. Old has the ones that have ended — they are '
              + 'kept, and so is everything that was typed at them.'
            : 'Nothing has ended on this engagement yet.'}
        </Typography>
      )}
      {rows.map((s) => {
        const unread = unseen.has(key(project, s.id))
        return (
        <Box key={s.id} onClick={() => onOpen(s.id)}
          onContextMenu={(e) => {
            if (!canWrite(project)) return
            e.preventDefault()
            // Select it too, so the menu visibly acts on the row
            // under the cursor. Without this the highlight stayed
            // on whatever was open and the menu looked like it
            // belonged to that one instead.
            onOpen(s.id)
            setMenu({ x: e.clientX, y: e.clientY, row: s })
          }}
          sx={{ px: 1.5, py: 1, cursor: 'pointer',
                borderBottom: `1px solid ${alpha(neon.purple, 0.14)}`,
                backgroundColor: s.id === open
                  ? alpha(neon.cyan, 0.1) : 'transparent',
                '&:hover': { backgroundColor: alpha(neon.cyan, 0.06) } }}>
          <Stack direction="row" spacing={0.8} sx={{ alignItems: 'center' }}>
            <Box sx={{ width: 7, height: 7, borderRadius: '50%',
                       flexShrink: 0,
                       bgcolor: STATE_COLOR[s.state] ?? neon.muted,
                       boxShadow: s.state === 'open'
                         ? glow(neon.green, 0.8) : undefined }} />
            <Box sx={{ fontFamily: `'Share Tech Mono', monospace`,
                       fontSize: 12, color: neon.text, overflow: 'hidden',
                       textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                       ...(unread ? blink(neon.green) : {}) }}>
              {title(s)}
            </Box>
          </Stack>
          <Stack direction="row" spacing={0.8}
            sx={{ alignItems: 'center', mt: 0.4, pl: 1.6 }}>
            <Box sx={{ fontSize: 10, color: neon.muted }}>
              {s.state}{s.agent_name ? ` · ${s.agent_name}` : ''}
            </Box>
            <Box sx={{ flex: 1 }} />
            {/* Open in the database and unreachable from here is a
                real and different state: the Ghost may have
                reconnected and not re-offered this stream. */}
            {s.state === 'open' && !s.connected && (
              <Tooltip title="Open, but this server is not holding its tunnel
                              right now. It should come back on its own.">
                <Box sx={{ fontSize: 9.5, color: neon.yellow }}>no route</Box>
              </Tooltip>
            )}
            {unread && (
              <Tooltip title="New output you have not read. Open it to
                              clear.">
                <Box sx={{ fontSize: 9.5, ...blink(neon.green) }}>new</Box>
              </Tooltip>
            )}
            <Box sx={{ fontSize: 10, color: alpha(neon.muted, 0.8) }}>
              {s.exchanges}
            </Box>
          </Stack>
          {whose(s) && (
            <Tooltip title={`${s.peer} — ${whose(s)}`
                            + (s.peer_geo?.asn ? ` (AS${s.peer_geo.asn})` : '')}>
              <Box sx={{ pl: 1.6, mt: 0.2, fontSize: 9.5,
                         color: alpha(neon.muted, 0.85), overflow: 'hidden',
                         textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {whose(s)}
              </Box>
            </Tooltip>
          )}
        </Box>
        )
      })}

      <Menu open={menu !== null} onClose={() => setMenu(null)}
        anchorReference="anchorPosition"
        anchorPosition={menu ? { top: menu.y, left: menu.x } : undefined}>
        <MenuItem disabled={kill.isPending}
          onClick={() => menu && kill.mutate(menu.row)}
          sx={{ fontSize: 12.5, color: neon.red }}>
          <DeleteIcon sx={{ fontSize: 16, mr: 1 }} />
          {kill.isPending ? 'Terminating…' : 'Terminate'}
        </MenuItem>
        {/* One entry, not two. Naming a session and saying which
            host it is on are the same gesture -- "this session is
            actually X" -- and an operator who has just read a
            hostname off the shell wants to record both without
            opening two dialogs. */}
        <MenuItem
          onClick={() => { if (menu) onEdit(menu.row); setMenu(null) }}
          sx={{ fontSize: 12.5 }}>
          <EditIcon sx={{ fontSize: 16, mr: 1 }} />
          Edit…
        </MenuItem>
      </Menu>



      {said && (
        <Alert severity="warning" variant="outlined"
          sx={{ m: 1, fontSize: 11 }} onClose={() => setSaid(null)}>
          {said}
        </Alert>
      )}
    </Stack>
  )
}

/** One session, as a terminal.
 *
 *  Deliberately not a pty emulator. What is shown is what was stored,
 *  which is what the shell actually sent -- control bytes and all --
 *  because the transcript is an engagement record and a tidied
 *  version of it is not what happened.
 */
function Terminal({ project, session, onEdit, onChanged }: {
  project: string
  session: C2Session
  onEdit: () => void
  onChanged: () => void
}) {
  // Terminal for working the shell, transcript for reading what
  // was done. They are different jobs and the same pane cannot do
  // both: a terminal shows a screen, a record shows who typed
  // what. Live sessions open on the terminal; ended ones have no
  // terminal to open.
  const [pane, setPane] = useState<'terminal' | 'transcript'>(
    session.state === 'open' ? 'terminal' : 'transcript')
  const [input, setInput] = useState('')
  const [said, setSaid] = useState<string | null>(null)
  // Cleaned by default. A PTY echoes what you type and paints a
  // prompt after it, so two of every four lines are noise -- but
  // the stored bytes are the engagement record, so raw is one
  // click away and nothing is rewritten.
  const [raw, setRaw] = useState(false)
  const endRef = useRef<HTMLDivElement | null>(null)
  const inputRef = useRef<HTMLInputElement | null>(null)

  const tail = useQuery({
    queryKey: ['c2-transcript', project, session.id],
    queryFn: () => api.c2Transcript(project, session.id),
    // Polled while it is live. A closed session cannot gain lines,
    // so polling one would be asking a question with a known answer.
    refetchInterval: session.state === 'open' ? POLL_MS : false,
  })
  const lines = useMemo(() => tail.data ?? [], [tail.data])

  useEffect(() => {
    endRef.current?.scrollIntoView({ block: 'end' })
  }, [lines])

  const send = useMutation({
    mutationFn: (data: string) => api.c2Send(project, session.id, data),
    onSuccess: (r) => {
      setInput('')
      // Belt and braces: the field is no longer disabled, so focus
      // should never have left -- but a re-render that replaces the
      // node would still lose it, and the cost of asking is nil.
      inputRef.current?.focus()
      setSaid(r.sent ? null : 'Accepted and recorded, but it could not be '
                            + 'sent — the tunnel is not up. The command is '
                            + 'in the transcript as attempted.')
      void tail.refetch()
      onChanged()
    },
    onError: (e) => setSaid((e as Error).message),
  })

  const live = session.state === 'open' && session.connected

  return (
    <Stack sx={{ flex: 1, minWidth: 0, minHeight: 0 }}>
      <Stack direction="row" spacing={1}
        sx={{ alignItems: 'center', px: 2, py: 1,
              borderBottom: `1px solid ${alpha(neon.purple, 0.2)}` }}>
        <Box sx={{ fontFamily: `'Share Tech Mono', monospace`,
                   fontSize: 12.5, color: neon.cyan }}>{title(session)}</Box>
        {/* Visible, because a right-click menu is an affordance
            nobody finds. The context menu stays for the list. */}
        <Tooltip title="Rename this session, or say which host it is on">
          <IconButton size="small" onClick={onEdit}
            sx={{ color: neon.muted, '&:hover': { color: neon.cyan } }}>
            <EditIcon sx={{ fontSize: 15 }} />
          </IconButton>
        </Tooltip>
        {session.peer && (
          <Tooltip title={whose(session)
            ? `${whose(session)}`
              + (session.peer_geo?.asn ? ` (AS${session.peer_geo.asn})` : '')
            : 'No geolocation for this address.'}>
            <Chip size="small" label={session.peer} sx={{
              height: 17, fontSize: 9.5, color: neon.muted,
              border: `1px solid ${alpha(neon.muted, 0.35)}` }} />
          </Tooltip>
        )}
        {whose(session) && (
          <Box sx={{ fontSize: 10, color: neon.muted, overflow: 'hidden',
                     textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                     maxWidth: 320 }}>
            {whose(session)}
          </Box>
        )}
        {/* Said where the operator is about to type. A shell in
            cleartext crossed the client's network where their
            monitoring can read every command, and that changes
            what you are willing to run on it. */}
        <Tooltip title={session.encrypted
          ? 'The ghost terminated TLS for this callback, so it did not '
            + 'cross the network in cleartext.'
          : 'Cleartext. Every command on this session crossed the '
            + 'client’s network readable — call back with '
            + '`socat openssl:host:port,verify=0` for TLS on the same port.'}>
          <Chip size="small" label={session.encrypted ? 'TLS' : 'cleartext'}
            sx={{ height: 17, fontSize: 9.5,
                  color: session.encrypted ? neon.green : neon.yellow,
                  border: `1px solid ${alpha(
                    session.encrypted ? neon.green : neon.yellow, 0.45)}` }} />
        </Tooltip>
        <Chip size="small" label={session.state} sx={{
          height: 17, fontSize: 9.5,
          color: STATE_COLOR[session.state] ?? neon.muted,
          border: `1px solid ${alpha(STATE_COLOR[session.state]
                                     ?? neon.muted, 0.45)}` }} />
        <Box sx={{ flex: 1 }} />
        <Tabs value={pane} onChange={(_e, v) => setPane(v)}
          sx={{ minHeight: 28, mr: 1 }}>
          <Tab value="terminal" label="Terminal" disabled={session.state !== 'open'}
            sx={{ ...TAB_SX, minHeight: 28, fontSize: 11 }} />
          <Tab value="transcript" label="Transcript"
            sx={{ ...TAB_SX, minHeight: 28, fontSize: 11 }} />
        </Tabs>
        {pane === 'transcript' && (
        <Tooltip title="Show exactly what the host sent — the echo of your
                        own command, the prompt, and the escape sequences.
                        That is what is stored; this view only hides it.">
          <Stack direction="row" spacing={0.4} sx={{ alignItems: 'center' }}>
            <Typography sx={{ fontSize: 10.5, color: neon.muted }}>raw</Typography>
            <Switch size="small" checked={raw}
              onChange={(e) => setRaw(e.target.checked)} />
          </Stack>
        </Tooltip>
        )}
      </Stack>

      {pane === 'terminal' ? (
        <Suspense fallback={
          <Box sx={{ flex: 1, display: 'flex', alignItems: 'center',
                     justifyContent: 'center', p: 3 }}>
            <CircularProgress size={20} sx={{ color: neon.cyan }} />
          </Box>
        }>
          <LiveTerminal project={project} session={session} />
        </Suspense>
      ) : (<>
      <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto', px: 2, py: 1.5,
                 bgcolor: alpha('#000', 0.35),
                 fontFamily: `'Share Tech Mono', monospace`, fontSize: 12,
                 lineHeight: 1.55 }}>
        {tail.isLoading && (
          <CircularProgress size={14} sx={{ color: neon.cyan }} />
        )}
        {lines.map((e) => <Line key={e.id} e={e} raw={raw} />)}
        <div ref={endRef} />
      </Box>

      {said && (
        <Alert severity="warning" variant="outlined"
          sx={{ fontSize: 11.5, mx: 2, mb: 1 }} onClose={() => setSaid(null)}>
          {said}
        </Alert>
      )}

      <Box sx={{ px: 2, py: 1.2,
                 borderTop: `1px solid ${alpha(neon.cyan, 0.22)}` }}>
        <TextField fullWidth size="small" value={input} autoComplete="off"
          inputRef={inputRef} autoFocus
          // NOT disabled while a command is in flight. Disabling an
          // input makes the browser blur it, and re-enabling does
          // not give focus back -- so every Enter meant clicking
          // into the box again before the next command. A shell is
          // typed at in bursts; that made it unusable.
          //
          // Sending two in quick succession is fine and is what a
          // shell does anyway.
          disabled={!live}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            // Enter sends. No Shift+Enter newline: a shell takes one
            // line at a time and a multi-line box would pretend
            // otherwise.
            if (e.key === 'Enter' && input.trim()) {
              e.preventDefault()
              send.mutate(input)
            }
          }}
          placeholder={live
            ? 'Type a command and press Enter…'
            : session.state === 'open'
              ? 'Open, but this server is not holding the tunnel right now.'
              : `This session is ${session.state}. The transcript is kept.`}
          slotProps={{ htmlInput: {
            style: { fontFamily: `'Share Tech Mono', monospace`,
                     fontSize: 12.5 } } }} />
      </Box>
      </>)}
    </Stack>
  )
}

function Line({ e, raw }: { e: C2Exchange; raw: boolean }) {
  const body = raw ? (e.output ?? '') : render(e.output, e.command)
  return (
    <Box sx={{ mb: 0.4 }}>
      {e.command !== null && (
        <Box sx={{ color: neon.green, whiteSpace: 'pre-wrap',
                   wordBreak: 'break-all' }}>
          <Box component="span" sx={{ color: neon.pink }}>$ </Box>
          {e.command}
          {e.actor && (
            <Box component="span" sx={{ fontSize: 10,
                                        color: alpha(neon.muted, 0.8) }}>
              {'  '}— {e.actor}
            </Box>
          )}
        </Box>
      )}
      {body && (
        <Box sx={{ color: neon.text, whiteSpace: 'pre-wrap',
                   wordBreak: 'break-all' }}>{body}</Box>
      )}
    </Box>
  )
}


/** Rename a session and say which host it is on.
 *
 *  Both in one dialog because they are the same gesture: an
 *  operator who has just read a hostname off the shell wants to
 *  record it and call the session something useful, and two modals
 *  for that is two modals.
 *
 *  The host is a DROPDOWN over the project's targets, because the
 *  answer is almost always a host the engagement already knows and
 *  typing it out invites a typo that silently creates a second
 *  target one character different. Free text is still allowed --
 *  `freeSolo` -- for the host nobody has recorded yet, which is
 *  the case a dropdown alone cannot serve.
 */
function EditSessionDialog({ project, row, onDone }: {
  project: string
  row: C2Session
  onDone: (message?: string) => void
}) {
  const qc = useQueryClient()
  const [label, setLabel] = useState(row.label ?? '')
  const [host, setHost] = useState<string>(row.host ?? '')
  const [err, setErr] = useState<string | null>(null)

  // Names only. This asked for every target row in the project —
  // 8.3 MB on a real engagement — to build a list of strings for one
  // autocomplete.
  //
  // Still sorted here. The server orders by the DATABASE's collation,
  // which is not the order JavaScript puts strings in: Postgres under
  // a UTF-8 locale compares letters first and punctuation second, so
  // `a-b.example` and `ab.example` land in a different place. Taking
  // the server's order would have quietly reshuffled this list.
  const targets = useQuery({
    queryKey: ['target-hosts', project],
    queryFn: () => api.targetHosts(project),
  })
  const hosts = useMemo(
    () => sortedStrings(targets.data?.hosts ?? []), [targets.data])

  const save = useMutation({
    mutationFn: async () => {
      // Only what changed. Re-pointing a session writes a timeline
      // entry and moves the compromise, so doing it on every save
      // would fill a target's history with moves that moved
      // nothing.
      if (label.trim() !== (row.label ?? '')) {
        await api.c2Label(project, row.id, label.trim())
      }
      const want = host.trim()
      if (want && want !== (row.host ?? '')) {
        await api.c2Retarget(project, row.id, want)
      }
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['c2-sessions', project] })
      void qc.invalidateQueries({ queryKey: ['targets'] })
      onDone()
    },
    onError: (e) => setErr((e as Error).message),
  })

  return (
    <Dialog open onClose={() => onDone()} maxWidth="xs" fullWidth>
      <DialogTitle sx={{ color: neon.cyan, fontSize: 15 }}>
        Edit session
      </DialogTitle>
      <DialogContent>
        <Stack spacing={2.4} sx={{ mt: 0.5 }}>
          <TextField fullWidth size="small" autoFocus value={label}
            label="Name" placeholder="jump box"
            helperText="What to call it here. The address it came from is
                        kept either way."
            onChange={(e) => { setLabel(e.target.value); setErr(null) }} />

          {/* Known targets ONLY -- no `freeSolo`. Typing filters the
              list; it does not add to it. A free-text box made a
              typo into a second target one character from the real
              one, with the session on it and the evidence for one
              machine split across two rows. A host is added on the
              Targets page, deliberately and once. */}
          <Autocomplete
            options={hosts}
            value={host || null}
            loading={targets.isLoading}
            onChange={(_e, v) => { setHost(v ?? ''); setErr(null) }}
            noOptionsText={targets.isLoading
              ? 'Loading this engagement’s hosts…'
              : 'No host matches. Add it on the Targets page first.'}
            renderInput={(params) => (
              <TextField {...params} size="small" label="Host"
                placeholder="start typing a host…"
                helperText={`This shell came from ${row.peer ?? 'an unknown '
                  + 'address'}, which may be a NAT egress rather than the `
                  + 'host itself. Pick the real one from this engagement.'} />
            )} />

          {err && <Alert severity="error" sx={{ fontSize: 11.5 }}>{err}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={() => onDone()} sx={{ color: neon.muted }}>
          Cancel
        </Button>
        <Button disabled={save.isPending} onClick={() => save.mutate()}
          sx={{ color: neon.green }}>
          {save.isPending ? 'Saving…' : 'Save'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}
