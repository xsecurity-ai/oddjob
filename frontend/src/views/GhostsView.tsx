import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions,
  DialogContent,
  DialogTitle, Divider, FormControlLabel, IconButton, ListItemText, Menu,
  MenuItem, Select, Stack,
  Step, StepLabel, Link, Switch,
  Tab, Tabs,
  Stepper, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import CloseIcon from '@mui/icons-material/Close'
import AddIcon from '@mui/icons-material/Add'
import DownloadIcon from '@mui/icons-material/Download'
import LanIcon from '@mui/icons-material/Lan'
import EditIcon from '@mui/icons-material/EditOutlined'
import ContentCopyIcon from '@mui/icons-material/ContentCopy'
import PowerSettingsNewIcon from '@mui/icons-material/PowerSettingsNew'
import TerminalIcon from '@mui/icons-material/Terminal'
import PauseCircleIcon from '@mui/icons-material/PauseCircle'
import PlayCircleIcon from '@mui/icons-material/PlayCircle'
import ArticleOutlinedIcon from '@mui/icons-material/ArticleOutlined'
import LockOpenIcon from '@mui/icons-material/LockOpenOutlined'
import LockIcon from '@mui/icons-material/LockOutlined'
import FullscreenIcon from '@mui/icons-material/Fullscreen'
import FullscreenExitIcon from '@mui/icons-material/FullscreenExit'
import AutorenewIcon from '@mui/icons-material/Autorenew'
import CloudIcon from '@mui/icons-material/CloudOutlined'
import ArrowDropDownIcon from '@mui/icons-material/ArrowDropDown'
import { PROVIDERS, providerName } from '../lib/cloudProviders'
import type { ColumnDef } from '../lib/columns'
import { splitVersion } from '../lib/cellFacts'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, type AgentEnrolled, type C2Listener, type C2Session, type GhostAgent,
  type GhostLogEntry, type GhostRouting,
} from '../lib/api'
import { useAuth } from '../lib/auth'
import { useOptimistic } from '../lib/useOptimistic'
import { DataTable } from '../components/DataTable'
import { GhostQueueDialog } from '../components/GhostQueueDialog'
import { GhostTasksTable } from '../components/GhostTasksTable'
import { GhostTrafficPanel } from '../components/GhostTrafficPanel'
import { PortPicker } from '../components/PortPicker'
import { neon, glow, TAB_SX, themed } from '../theme'
import { ProxySetupDialog } from '../components/ProxySetupDialog'
// Lazy, like C2View: xterm is a heavy dependency and most visits to the
// Ghosts page never open a terminal.
const LiveTerminal = lazy(() => import('../components/LiveTerminal')
  .then((m) => ({ default: m.LiveTerminal })))
import { GhostDebugView } from './GhostDebugView'
import { CountryPicker } from '../components/CountryPicker'
import { CloudProvisionDialog, effectiveKey } from '../components/CloudAccountPanel'
import { AutoscalingPanel } from '../components/AutoscalingPanel'
import { parse, push, replace, useRouteParam, useTab } from '../lib/route'

/** The tabs this view renders. Module-level for the same reason as
 *  every other tab list: the validated set and the rendered tabs are
 *  one list, so they cannot drift. */
const GHOST_TABS = ['fleet', 'tasks', 'debug', 'traffic'] as const

const STATUS_COLOR: Record<string, string> = themed(() => ({
  // `busy` is its own color because it is not a degraded state: the
  // agent is working. It stopped heartbeating only because it runs one
  // task at a time, and showing it grey alongside genuinely dead
  // agents was how a healthy long scan looked like a failure.
  //
  // `lost` is orange and not red, because red is `disabled` and that
  // one is a decision somebody made. Lost is a thing that happened,
  // and it is louder than `offline` grey on purpose: offline agents
  // come back, and a lost one has had its work taken off it.
  online: neon.green, busy: neon.cyan, offline: neon.muted,
  disabled: neon.red, lost: neon.orange,
}))

const OS_LABEL: Record<string, string> = {
  linux: 'Linux', darwin: 'macOS', windows: 'Windows',
}

/** How the ghost found the address it reported. The labels matter
 *  because the addresses do not distinguish themselves: 10.1.2.3 read
 *  off a container's own interface and 10.1.2.3 read off the host's
 *  routing table are the same fourteen characters and mean different
 *  things to anyone writing an incident notification. */
const IP_SOURCE: Record<string, string> = {
  'public-service': 'asked an external service what it sees',
  'host-route': 'the host routing table',
  'container-host-netns': "the host's own network namespace",
  'container-internal': 'the container\'s private address — NOT what the '
    + 'client will see',
  interface: 'an interface on the host',
  unknown: 'could not be determined',
}

/** A provisioned ghost's instance state. `running` is the healthy
 *  one; `cycling` is a fresh address being bound and is not a fault. */
const CLOUD_COLOR: Record<string, string> = themed(() => ({
  provisioning: neon.cyan, running: neon.green, cycling: neon.yellow,
  error: neon.red, terminating: neon.orange, terminated: neon.muted,
}))

/** Whether the instance is there to act on. A cycle or terminate
 *  against one already going away would only come back refused. */
const cloudLive = (a: GhostAgent) =>
  a.cloud_account_id != null
  && !['terminating', 'terminated'].includes(a.cloud_state ?? '')

/** "4m ago" — a heartbeat is only useful relative to now. */
const isV6 = (ip?: string | null) => !!ip && ip.includes(':')
// Loopback, private and carrier-NAT ranges: a proxy or tunnel, not an egress.
const INNER_V4 = /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/
/** What the IPv4 column shows: the ghost's own IPv4; failing that, a public
 *  IPv4 we saw it connect from; failing that, whatever it reported. */
const shownIp = (row: { outbound_ip?: string | null; last_ip?: string | null }) => {
  const own = row.outbound_ip, seen = row.last_ip
  if (own && !isV6(own)) return own
  if (seen && !isV6(seen) && !INNER_V4.test(seen)) return seen
  return own ?? seen ?? ''
}

function ago(iso: string | null): string {
  if (!iso) return 'never'
  const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 0) return 'just now'
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

/** Format a [0,1] fraction as a percentage for the tooltip. */
function pct(f: number | null | undefined): string {
  if (f == null || f < 0) return '—'
  return `${Math.round((1 - f) * 100)}%`
}

/** The tooltip text for a ghost row's pressure. */
function pressureTooltip(row: GhostAgent): string {
  const cpu = pct(row.cpu_idle)
  const mem = pct(row.mem_free)
  const disk = pct(row.disk_free)
  return `CPU load ${cpu} · Mem used ${mem} · Disk used ${disk}`
}

/** A minimal inline SVG sparkline. Values are fractions in [0,1]; -1 = unknown. */
function Sparkline({ values, color, label }: {
  values: number[]; color: string; label: string
}) {
  const W = 120, H = 36, PAD = 2
  const valid = values.filter(v => v >= 0)
  if (valid.length < 2) {
    return (
      <Box sx={{ width: W, height: H + 14 }}>
        <Typography sx={{ fontSize: 9, color: neon.muted, lineHeight: 1 }}>{label}</Typography>
        <Typography sx={{ fontSize: 10, color: neon.muted }}>—</Typography>
      </Box>
    )
  }
  const n = values.length
  const pts = values.map((v, i) => {
    if (v < 0) return null
    const x = PAD + (i / (n - 1)) * (W - 2 * PAD)
    const y = PAD + (1 - v) * (H - 2 * PAD)
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).filter(Boolean).join(' ')
  const last = valid[valid.length - 1]
  return (
    <Box sx={{ width: W, height: H + 14 }}>
      <Typography sx={{ fontSize: 9, color: neon.muted, lineHeight: 1 }}>{label}</Typography>
      <svg width={W} height={H} style={{ display: 'block' }}>
        <polyline points={pts} fill="none" stroke={color} strokeWidth={1.5} />
      </svg>
      <Typography sx={{ fontSize: 10, color: color, fontFamily: "'Share Tech Mono', monospace" }}>
        {Math.round((1 - last) * 100)}%
      </Typography>
    </Box>
  )
}

/** Detail panel shown when a ghost name is clicked. */
function GhostDetailPanel({ agent, onClose, canCycle, canKill,
                            cycling, cycleError, onCycle, onKill }: {
  agent: GhostAgent; onClose: () => void
  /** `user` on the project may move an address; only `admin` may
   *  destroy the instance. */
  canCycle: boolean; canKill: boolean
  cycling: boolean; cycleError: string | null
  onCycle: () => void; onKill: () => void
}) {
  const hist = agent.pressure_history ?? []
  const cpuVals = hist.map(h => h.cpu)
  const memVals = hist.map(h => h.mem)
  const diskVals = hist.map(h => h.disk)
  // Running task count over time: derive from history timestamps + current.
  const runningNow = agent.running_tasks ?? 0

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <Box sx={{ width: 8, height: 8, borderRadius: '50%',
          bgcolor: STATUS_COLOR[agent.status] ?? neon.muted,
          boxShadow: glow(STATUS_COLOR[agent.status] ?? neon.muted, 0.8) }} />
        <Typography variant="subtitle2" sx={{ color: neon.pink }}>
          {agent.name}
        </Typography>
        <Chip label={agent.status} size="small" sx={{ fontSize: 10 }} />
      </DialogTitle>
      <DialogContent>
        {/* Pressure charts in a single row */}
        <Stack direction="row" spacing={2} sx={{ mb: 2 }}>
          <Sparkline values={cpuVals} color={neon.cyan} label="CPU load" />
          <Sparkline values={memVals} color={neon.pink} label="Memory used" />
          <Sparkline values={diskVals} color={neon.green} label="Disk used" />
          <Box sx={{ width: 120, height: 50 }}>
            <Typography sx={{ fontSize: 9, color: neon.muted, lineHeight: 1 }}>Tools running</Typography>
            <Typography sx={{ fontSize: 22, fontWeight: 700, color: neon.cyan,
              fontFamily: "'Share Tech Mono', monospace" }}>
              {runningNow}
            </Typography>
            <Typography sx={{ fontSize: 9, color: neon.muted }}>
              / {agent.max_parallel ?? '?'} max
            </Typography>
          </Box>
        </Stack>

        <Divider sx={{ borderColor: alpha(neon.muted, 0.2), mb: 1.5 }} />

        {/* Current state */}
        <Stack spacing={0.75}>
          <Typography sx={{ fontSize: 11, color: neon.muted }}>
            Host: {agent.hostname ?? '—'} · {agent.platform ?? ''} {agent.arch ?? ''}
          </Typography>
          <Typography sx={{ fontSize: 11, color: neon.muted }}>
            Version: {agent.version ?? '—'} · Last seen: {ago(agent.last_seen)}
          </Typography>
          <Typography sx={{ fontSize: 11, color: neon.muted }}>
            Capacity: {agent.capacity ?? '?'} ({agent.capacity_reason || 'auto'})
            {' · '}Override: {agent.parallel_override != null ? agent.parallel_override : 'none'}
          </Typography>
          {agent.running.length > 0 && (
            <Box sx={{ mt: 0.5 }}>
              <Typography sx={{ fontSize: 10, color: neon.muted, mb: 0.25 }}>
                Currently running:
              </Typography>
              {agent.running.map(r => (
                <Typography key={r.id} sx={{ fontSize: 10.5, color: neon.cyan,
                  fontFamily: "'Share Tech Mono', monospace" }}>
                  · {r.kind} — {r.subject}
                </Typography>
              ))}
            </Box>
          )}
        </Stack>

        {agent.cloud_account_id != null && (
          <>
            <Divider sx={{ borderColor: alpha(neon.muted, 0.2), my: 1.5 }} />
            <CloudDetail agent={agent} canCycle={canCycle}
              canKill={canKill} cycling={cycling}
              cycleError={cycleError} onCycle={onCycle}
              onKill={onKill} />
          </>
        )}
        {(agent.active_blocks ?? []).length > 0 && (
          <>
            <Divider sx={{ borderColor: alpha(neon.muted, 0.2), my: 1.5 }} />
            <BlockList agent={agent} />
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}

/** The cloud half of the detail panel: where the instance is, what
 *  state Oddjob last saw it in, and how often its address has moved. */
function CloudDetail({ agent, canCycle, canKill, cycling, cycleError,
                       onCycle, onKill }: {
  agent: GhostAgent; canCycle: boolean; canKill: boolean
  cycling: boolean; cycleError: string | null
  onCycle: () => void; onKill: () => void
}) {
  const state = agent.cloud_state ?? 'unknown'
  const live = cloudLive(agent)
  return (
    <Stack spacing={0.75}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
        <CloudIcon sx={{ fontSize: 16, color: neon.cyan }} />
        <Typography sx={{ fontSize: 11, color: neon.cyan, fontWeight: 600 }}>
          {providerName(agent.cloud_provider)}
        </Typography>
        <Chip size="small" label={state} sx={{ height: 18, fontSize: 10,
          color: CLOUD_COLOR[state] ?? neon.muted,
          bgcolor: alpha(CLOUD_COLOR[state] ?? neon.muted, 0.14) }} />
      </Stack>
      <Typography sx={{ fontSize: 11, color: neon.muted }}>
        Instance: {agent.cloud_instance_id ?? '—'} · {agent.cloud_region ?? '—'}
      </Typography>
      <Typography sx={{ fontSize: 11, color: neon.muted }}>
        Public IP: <Box component="span" sx={{ color: neon.text,
          fontFamily: 'ui-monospace, monospace' }}>{agent.outbound_ip ?? '—'}</Box>
        {agent.cloud_has_eip === false && (
          <Box component="span" sx={{ color: neon.yellow }}> (no reserved address)</Box>
        )}
        {' · '}Cycled {agent.cloud_ip_cycles ?? 0} time(s)
        {agent.cloud_ip_cycled_at ? `, last ${ago(agent.cloud_ip_cycled_at)}` : ''}
        {(agent.cloud_cycle_failures ?? 0) > 0
          ? ` · ${agent.cloud_cycle_failures} failed in a row, backing off` : ''}
      </Typography>
      {agent.cloud_hint && (
        <Alert severity="warning" sx={{ fontSize: 11.5, py: 0 }}>
          {agent.cloud_hint}
        </Alert>
      )}
      {agent.cloud_note && (
        <Alert severity={state === 'error' ? 'error'
          : (agent.cloud_cycle_failures ?? 0) > 0 || agent.cloud_has_eip === false
            ? 'warning' : 'info'} sx={{ fontSize: 11.5, py: 0 }}>
          {agent.cloud_note}
        </Alert>
      )}
      {live && (canCycle || canKill) && (
        <Stack direction="row" spacing={1} sx={{ pt: 0.5 }}>
          {canCycle && (
            <Button size="small" variant="outlined" startIcon={<AutorenewIcon />}
              disabled={cycling || state === 'cycling'} onClick={onCycle}
              sx={{ color: neon.yellow, borderColor: alpha(neon.yellow, 0.5) }}>
              {cycling || state === 'cycling' ? 'Cycling…' : 'Cycle IP'}
            </Button>
          )}
          {/* The one kill path: for a cloud ghost it also terminates
              the instance and releases its address. */}
          {canKill && (
            <Button size="small" variant="outlined" startIcon={<PowerSettingsNewIcon />}
              onClick={onKill}
              sx={{ color: neon.red, borderColor: alpha(neon.red, 0.5) }}>
              Kill (terminate instance)
            </Button>
          )}
        </Stack>
      )}
      {cycleError && <Alert severity="error" sx={{ fontSize: 11.5 }}>{cycleError}</Alert>}
    </Stack>
  )
}

/** Hosts refusing this ghost right now, from its own baseline. The
 *  dispatcher is steering their work to other ghosts while these last. */
function BlockList({ agent }: { agent: GhostAgent }) {
  const blocks = agent.active_blocks ?? []
  return (
    <Box>
      <Typography sx={{ fontSize: 10, color: neon.muted, mb: 0.5 }}>
        Blocked by {blocks.length} host(s) — their work goes to other ghosts meanwhile:
      </Typography>
      {blocks.map((b) => (
        <Box key={b.host} sx={{ fontSize: 10.5, lineHeight: 1.5,
                                fontFamily: "'Share Tech Mono', monospace" }}>
          <Box component="span" sx={{ color: neon.red }}>{b.host}</Box>
          <Box component="span" sx={{ color: neon.text }}>
            {' '}{b.waf ?? (b.status ? `HTTP ${b.status}` : 'refused')}
          </Box>
          {b.evidence && (
            <Box component="span" sx={{ color: neon.muted }}> · {b.evidence}</Box>
          )}
          <Box component="span" sx={{ color: neon.muted }}>
            {' '}· since {ago(b.first_seen)}{b.hits > 1 ? ` · ×${b.hits}` : ''}
          </Box>
        </Box>
      ))}
    </Box>
  )
}

function Mono({ children }: { children: React.ReactNode }) {
  return (
    <Box component="pre" sx={{
      fontFamily: 'ui-monospace, Menlo, monospace', fontSize: 11.5, m: 0,
      p: 1.2, borderRadius: 1, overflowX: 'auto', whiteSpace: 'pre-wrap',
      wordBreak: 'break-all', bgcolor: alpha('#000', 0.45),
      border: `1px solid ${alpha(neon.cyan, 0.18)}`, color: neon.text,
    }}>{children}</Box>
  )
}

function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false)
  return (
    <Tooltip title={done ? 'Copied' : 'Copy'}>
      <IconButton size="small" onClick={() => {
        navigator.clipboard?.writeText(text)
        setDone(true); setTimeout(() => setDone(false), 1200)
      }}>
        <ContentCopyIcon sx={{ fontSize: 15, color: done ? neon.green : neon.muted }} />
      </IconButton>
    </Tooltip>
  )
}

/** Both architectures for the chosen OS, because the operator knows
 *  which machine they are walking to and we do not. */
function DownloadRow({ os }: { os: string }) {
  const { data } = useQuery({
    queryKey: ['ghost-downloads'],
    queryFn: () => api.ghostDownloads(),
    staleTime: 300000,
  })
  const builds = (data?.builds ?? []).filter((b) => b.os === os)
  if (!data) return null
  if (!builds.some((b) => b.available)) {
    // Said plainly rather than shown as a dead button: an image built
    // without the Go stage genuinely has none, and that is a build
    // problem, not something the operator can click past.
    return (
      <Alert severity="warning" sx={{ mt: 0.5 }}>
        This Oddjob has no {OS_LABEL[os] ?? os} agent binary to hand out.
        They are built into the image; in a development checkout, run
        {' '}<code>make release</code> in <code>ghost/</code>.
      </Alert>
    )
  }
  return (
    <Stack direction="row" spacing={1} sx={{ mt: 0.5 }}>
      {builds.map((b) => (
        <Button key={b.arch} size="small" variant="outlined"
          startIcon={<DownloadIcon />}
          disabled={!b.available}
          href={api.ghostDownloadUrl(b.os, b.arch)}
          download={b.name}
          sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.5) }}>
          {b.arch}
          <Box component="span" sx={{ color: neon.muted, ml: 0.8, fontSize: 11 }}>
            {(b.bytes / 1048576).toFixed(1)} MB
          </Box>
        </Button>
      ))}
    </Stack>
  )
}

// ----------------------------------------------------------- the wizard
function DeployWizard({ project, onClose }:
  { project: string; onClose: () => void }) {
  const qc = useQueryClient()
  const [step, setStep] = useState(0)
  const [name, setName] = useState('')
  const [mode, setMode] = useState<'callback' | 'call_in'>('callback')
  const [os, setOs] = useState<'linux' | 'darwin' | 'windows'>('linux')
  const [done, setDone] = useState<AgentEnrolled | null>(null)

  const enroll = useMutation({
    mutationFn: () => api.enrollAgent(project, {
      name: name.trim(), connection_mode: mode, target_os: os,
    }),
    onSuccess: (e) => {
      setDone(e); setStep(3)
      qc.invalidateQueries({ queryKey: ['ghost-agents', project] })
    },
  })

  const origin = window.location.origin
  const win = os === 'windows'
  const bin = win ? 'ghost.exe' : './ghost'
  const cmd = done ? [
    `${bin} run \\`,
    `  --server ${origin} \\`,
    `  --enroll ${done.enroll_token} \\`,
    ...(mode === 'call_in'
      ? [`  --listen 0.0.0.0:7777 \\`, `  --advertise https://this-host:7777 \\`]
      : []),
    `  --name ${done.agent.name}`,
  ].join('\n').replace(/\\\n/g, win ? '`\n' : '\\\n') : ''

  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle sx={{ color: neon.cyan }}>
        Deploy a Ghost on {project}
      </DialogTitle>
      <DialogContent>
        <Stepper activeStep={step} sx={{ mb: 3, mt: 1 }}>
          {['Direction', 'Platform', 'Name', 'Run it'].map((l) => (
            <Step key={l}><StepLabel>{l}</StepLabel></Step>
          ))}
        </Stepper>

        {step === 0 && (
          <Stack spacing={1.5}>
            <Typography variant="body2" sx={{ color: neon.muted }}>
              Which way does the connection go?
            </Typography>
            {([
              ['callback', 'Ghost calls back  (recommended)',
               'The agent dials out and holds the connection open. Works from ' +
               'inside a client network behind NAT, with nothing exposed and no ' +
               'inbound firewall rule to ask for.'],
              ['call_in', 'Oddjob calls in',
               'Oddjob reaches the agent on a port it listens on. Only for a host ' +
               'that cannot dial out but can be reached — it needs an inbound rule, ' +
               'and that port becomes something an attacker can find.'],
            ] as const).map(([v, title, why]) => (
              <Box key={v} onClick={() => setMode(v)}
                sx={{ p: 1.5, borderRadius: 1, cursor: 'pointer',
                      border: `1px solid ${alpha(mode === v ? neon.green : neon.muted, mode === v ? 0.7 : 0.25)}`,
                      bgcolor: mode === v ? alpha(neon.green, 0.07) : 'transparent' }}>
                <Box sx={{ color: mode === v ? neon.green : neon.text, fontWeight: 600,
                           fontSize: 13.5 }}>{title}</Box>
                <Box sx={{ color: neon.muted, fontSize: 12, mt: 0.4 }}>{why}</Box>
              </Box>
            ))}
          </Stack>
        )}

        {step === 1 && (
          <Stack spacing={1.5}>
            <Typography variant="body2" sx={{ color: neon.muted }}>
              What is it being deployed on? This picks the binary and the
              install snippet — the agent reports its own platform once it
              connects, and the two are shown separately so a mismatch is
              visible rather than assumed away.
            </Typography>
            <TextField select size="small" label="Operating system" value={os}
              onChange={(e) => setOs(e.target.value as typeof os)}
              sx={{ maxWidth: 280 }}>
              {Object.entries(OS_LABEL).map(([v, l]) => (
                <MenuItem key={v} value={v}>{l}</MenuItem>
              ))}
            </TextField>
          </Stack>
        )}

        {step === 2 && (
          <Stack spacing={1.5}>
            <Typography variant="body2" sx={{ color: neon.muted }}>
              A name you will recognise in the list — where it sits, not what
              it is. &ldquo;dmz-jump-01&rdquo; beats &ldquo;ghost1&rdquo;.
            </Typography>
            <TextField size="small" label="Name" value={name} autoFocus
              onChange={(e) => setName(e.target.value)} sx={{ maxWidth: 320 }} />
            {enroll.error ? <Alert severity="error">{String(enroll.error)}</Alert> : null}
          </Stack>
        )}

        {step === 3 && done && (
          <Box>
            <Alert severity="warning" sx={{ mb: 2 }}>
              This token is shown <strong>once</strong> and is good for a
              short while. The agent trades it on first run for a keypair it
              generates itself — the private half never leaves that host, and
              Oddjob stores only the public half.
            </Alert>
            <Typography variant="body2" sx={{ color: neon.muted, mb: 1.5 }}>
              It is bound to <strong>{project}</strong>. Everything this agent
              finds imports into {project}, it only ever takes tasking from
              {' '}{project}, and it pins this Oddjob — it will not accept
              instructions from any other.
            </Typography>
            <Typography variant="overline" sx={{ color: neon.cyan,
                                                 display: 'block', mt: 1 }}>
              Get the binary
            </Typography>
            <DownloadRow os={os} />

            <Stack
              direction="row"
              sx={{
                alignItems: "center",
                mt: 2
              }}>
              <Typography variant="overline" sx={{ color: neon.cyan, flex: 1 }}>
                Then, on the {OS_LABEL[os]} host
              </Typography>
              <Copy text={cmd} />
            </Stack>
            <Mono>{cmd}</Mono>
            {mode === 'call_in' && (
              <Alert severity="info" sx={{ mt: 2 }}>
                Set <code>--advertise</code> to a URL this Oddjob can actually
                reach, and open 7777 to it only.
              </Alert>
            )}
          </Box>
        )}
      </DialogContent>
      <DialogActions>
        {step > 0 && step < 3 && (
          <Button onClick={() => setStep((s) => s - 1)} sx={{ color: neon.muted }}>
            Back
          </Button>
        )}
        {step < 2 && (
          <Button onClick={() => setStep((s) => s + 1)} sx={{ color: neon.cyan }}>
            Next
          </Button>
        )}
        {step === 2 && (
          <Button disabled={!name.trim() || enroll.isPending}
            onClick={() => enroll.mutate()} sx={{ color: neon.green }}>
            {enroll.isPending ? 'Enrolling…' : 'Enroll'}
          </Button>
        )}
        {step === 3 && (
          <Button onClick={onClose} sx={{ color: neon.green }}>
            I have copied it
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}

// ---------------------------------------------------------- the routing
/** What each routing mode does, as a balloon rather than a sentence
 *  beside the control.
 *
 *  Inline it was prose whose length changed with the selection, which
 *  pushed Parallel onto a second row. It is also read once, on the way
 *  to choosing -- so it belongs on the options, where the answer
 *  arrives BEFORE the choice, not after it.
 */
const MODE_LABEL: Record<string, string> = {
  mesh: 'Mesh', primary: 'Primary', geo: 'By region',
}

const MODE_HELP: Record<string, string> = {
  mesh: 'Whichever agent asks first takes the next pooled task.',
  primary: 'One agent does the work and the rest stand by. The primary is '
    + 'derived — the enabled, online agent with the lowest priority — so if '
    + 'it stops heartbeating the next takes over on the next poll.',
  geo: 'Pooled tasks run on an agent serving their region, or wait. A task '
    + 'with no region is refused rather than guessed at.',
}

/** Kinds offered under "Limit a kind": the ones whose memory or load
 *  a slot does not describe. The server accepts any task kind. */
const LIMITABLE_KINDS = [
  'nuclei_dast', 'nuclei', 'nuclei_tech', 'nuclei_confirm', 'katana',
  'screenshot', 'browse', 'amass', 'httpx', 'semgrep', 'trufflehog', 'osv', 'nmap',
  'masscan', 'gobuster', 'params', 'xss', 'graphql', 'smb_shares',
]

export function Routing({ project, routing: served }:
  { project: string; routing: GhostRouting | undefined }) {
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  const [queueOpen, setQueueOpen] = useState(false)
  // The kind picked in "Limit a kind", waiting for its number.
  const [limKind, setLimKind] = useState('')
  // Every control on this row is optimistic (`lib/optimistic.ts`): it
  // moves on the click, the PUT follows, and the routing the server
  // answers with goes straight into the cache — so a value it refused
  // or adjusted is what shows once it has spoken. One key per control,
  // and one per kind limit, so changing Parallel while a mode change is
  // in flight does not make either one's answer overwrite the other.
  const opt = useOptimistic()
  const keyOf = (f: string) => `routing:${project}:${f}`
  type RoutingBody = Parameters<typeof api.setGhostRouting>[1]
  const set = (f: string, body: RoutingBody, next: unknown, label: string,
               reconcile: (r: GhostRouting) => unknown) =>
    void opt.run({
      key: keyOf(f), next, label, reconcile,
      send: () => api.setGhostRouting(project, body),
      onSuccess: (r) => qc.setQueryData(['ghost-routing', project], r),
      onSettled: () => void qc.invalidateQueries({ queryKey: ['ghost-routing', project] }),
    })
  // After the hooks: the early return below is conditional and moving
  // a hook above it would change the order between renders.
  if (!served) return null
  // What the row shows: the server's routing with any in-flight change
  // laid over it. A kind limit of 0 is the server's "remove", so an
  // optimistic 0 drops the chip at once, exactly as the answer will.
  const limits: Record<string, number> = {}
  for (const k of new Set([...Object.keys(served.kind_limits ?? {}),
                           ...LIMITABLE_KINDS])) {
    const n = opt.value(keyOf(`kind:${k}`), served.kind_limits?.[k] ?? 0)
    if (n > 0) limits[k] = n
  }
  const routing: GhostRouting = {
    ...served,
    mode: opt.value(keyOf('mode'), served.mode),
    max_parallel: opt.value(keyOf('max_parallel'), served.max_parallel),
    scan_countries: opt.value(keyOf('scan_countries'), served.scan_countries),
    kind_limits: limits,
  }
  const pendingSx = (f: string) => (opt.pending(keyOf(f))
    // Subtle: a dimmed outline while the save is in flight. The value
    // has already changed; this only says it is not confirmed yet.
    ? { '& .MuiOutlinedInput-notchedOutline': { borderStyle: 'dashed' } }
    : {})
  return (
    // ONE row. Routing, Parallel and the country gate are three
    // controls of the same shape, so they centre against each other
    // and need no grouping -- the nested Stack this replaced existed
    // only because the gate used to be a tall block with a caption
    // above and help below, and it is now a control like the others.
    //
    // `useFlexGap` with `flexWrap` so the row wraps on a narrow window
    // rather than forcing the page sideways; `spacing` alone does not
    // survive a wrap.
    <Stack direction="row" spacing={1.5} useFlexGap sx={{
      mb: 1.5, alignItems: 'center', flexWrap: 'wrap',
    }}>
        {/* What the mode MEANS is a balloon, not a sentence beside the
            control. Spelled out inline it was a line of prose that
            changed length with the selection and pushed Parallel onto
            another row; the operator reads it once, on the way to
            choosing, and then never again. Each option carries its own
            so the answer arrives BEFORE the choice is made, which is
            the point at which it is wanted. */}
        <Tooltip title={MODE_HELP[routing.mode] ?? ''} enterDelay={200}>
          <TextField select size="small" label="Routing" value={routing.mode}
            disabled={!canWrite(project)}
            onChange={(e) => set('mode', { mode: e.target.value }, e.target.value,
              `set routing to ${MODE_LABEL[e.target.value] ?? e.target.value}`,
              (r) => r.mode)}
            sx={{ width: 150, ...pendingSx('mode') }}>
            {(['mesh', 'primary', 'geo'] as const).map((m) => (
              <MenuItem key={m} value={m}>
                <Tooltip title={MODE_HELP[m]} placement="right"
                  enterDelay={200}>
                  <Box sx={{ width: '100%' }}>{MODE_LABEL[m]}</Box>
                </Tooltip>
              </MenuItem>
            ))}
          </TextField>
        </Tooltip>
        {/* Beside Routing, because the two are one decision: how work
            is spread, and how much of it at once. */}
        <Tooltip title="How many tasks one agent may run at once on this engagement. Unlimited (the default) leaves it to each agent, which works out what its own host can stand — cores, memory, what masscan managed to emit. A number is a ceiling on top of that, for a fragile estate.">
          <TextField select size="small" label="Parallel"
            sx={{ width: 130, ...pendingSx('max_parallel') }}
            value={routing.max_parallel}
            disabled={!canWrite(project)}
            onChange={(e) => {
              const n = Number(e.target.value)
              set('max_parallel', { max_parallel: n }, n,
                `set the engagement's parallel ceiling to ${n === 0 ? 'unlimited' : n}`,
                (r) => r.max_parallel)
            }}>
            {[0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 16, 24, 32].map((n) => (
              <MenuItem key={n} value={n}>{n === 0 ? 'Unlimited' : n}</MenuItem>
            ))}
          </TextField>
        </Tooltip>
        {/* Per-kind ceilings, per ghost. Beside Parallel because they
            are the same decision made for one kind: a slot is not a
            fixed amount of memory, and a nuclei_dast that grows to
            600 MB is the case that needed saying separately. */}
        {Object.entries(routing.kind_limits ?? {}).map(([k, n]) => (
          <Tooltip key={k} title={`No ghost runs more than ${n} ${k} at once on this engagement. Pick the kind again under "Limit a kind" to change the number.`}>
            <Chip size="small" label={`${k} ≤ ${n}/ghost`}
              onDelete={canWrite(project)
                ? () => set(`kind:${k}`, { kind_limits: { [k]: 0 } }, 0,
                            `remove the ${k} limit`,
                            (r) => r.kind_limits?.[k] ?? 0)
                : undefined}
              sx={{ height: 21, fontSize: 11 }} />
          </Tooltip>
        ))}
        {canWrite(project) && (
          <Tooltip title="Cap how many tasks of one kind any single ghost runs at once — for a kind that needs more memory than a slot, such as nuclei_dast on a memory-capped ghost.">
            <TextField select size="small" label="Limit a kind" sx={{ width: 150 }}
              value={limKind}
              onChange={(e) => setLimKind(e.target.value)}>
              {LIMITABLE_KINDS.map((k) => (
                <MenuItem key={k} value={k}>{k}</MenuItem>
              ))}
            </TextField>
          </Tooltip>
        )}
        {limKind && (
          <TextField select size="small" label="per ghost" sx={{ width: 100 }}
            value={routing.kind_limits?.[limKind] ?? ''}
            onChange={(e) => {
              const n = Number(e.target.value)
              const k = limKind
              set(`kind:${k}`, { kind_limits: { [k]: n } }, n,
                  `limit ${k} to ${n} per ghost`,
                  (r) => r.kind_limits?.[k] ?? 0)
              setLimKind('')
            }}>
            {[1, 2, 3, 4, 6, 8].map((n) => (
              <MenuItem key={n} value={n}>{n}</MenuItem>
            ))}
          </TextField>
        )}
        {/* `primary` is the one mode whose state is not in the label:
            WHICH agent is serving is an observation, it changes on its
            own, and a tooltip nobody is hovering cannot report it. */}
        {routing.mode === 'primary' && (
          <Box sx={{ color: neon.muted, fontSize: 12 }}>
            {routing.current_primary_name
              ? <>Serving now: <Box component="span" sx={{ color: neon.green }}>
                  {routing.current_primary_name}</Box></>
              : 'No agent is online to be primary.'}
          </Box>
        )}
        {/* Always shown, including at zero. The queue depth is the
            number an operator checks to know whether a submission landed,
            and a chip that only appears when work is waiting cannot
            answer "did anything queue?" — absence looked identical to
            never having rendered. */}
        <Tooltip title={routing.unassigned_tasks > 0
          ? 'Open the queue: Oddjob holds these until an agent reports it is ready, and anything not yet started can be taken back out.'
          : 'Nothing waiting for the pool. Open it to see work addressed to one agent that has not been picked up.'}>
          <Chip size="small" clickable onClick={() => setQueueOpen(true)}
            label={`${routing.unassigned_tasks} queued`}
            sx={{ height: 21, fontSize: 11, fontWeight: 600,
                  color: routing.unassigned_tasks > 0 ? neon.yellow : neon.muted,
                  bgcolor: alpha(routing.unassigned_tasks > 0
                                 ? neon.yellow : neon.muted, 0.14),
                  border: `1px solid ${alpha(routing.unassigned_tasks > 0
                                             ? neon.yellow : neon.muted, 0.45)}`,
                  '&:hover': { bgcolor: alpha(neon.yellow, 0.26) } }} />
        </Tooltip>
        {/* The queue depth on its own cannot answer "is anything
            happening". 416 queued beside 8 running reads as stalled,
            and on a fleet finishing 377 an hour with a median task of
            25 seconds the rows churn too fast to watch -- which is
            exactly how an operator came to conclude no ghost was
            taking work. The rate, and how long the backlog has left
            at that rate, is the answer. */}
        {(routing.completed_last_hour > 0 || routing.running_tasks > 0) && (
          <Tooltip title={
            `${routing.running_tasks} task(s) running right now, and `
            + `${routing.completed_last_hour} finished in the last hour. `
            + (routing.unassigned_tasks > 0 && routing.completed_last_hour > 0
              ? 'The estimate assumes the fleet keeps up that rate — it is '
                + 'arithmetic on the last hour, not a prediction.'
              : 'Nothing is waiting, so there is nothing to drain.')}>
            <Chip size="small" sx={{
              height: 21, fontSize: 11, color: neon.green,
              bgcolor: alpha(neon.green, 0.12),
              border: `1px solid ${alpha(neon.green, 0.4)}`,
            }} label={
              `${routing.running_tasks} running · ${routing.completed_last_hour}/h`
              + (routing.unassigned_tasks > 0 && routing.completed_last_hour > 0
                ? ` · ~${(routing.unassigned_tasks / routing.completed_last_hour)
                    .toFixed(1)}h left`
                : '')
            } />
          </Tooltip>
        )}
        {queueOpen && (
          <GhostQueueDialog project={project} onClose={() => setQueueOpen(false)} />
        )}
        {routing.unassigned_tasks > 0 && routing.eligible === 0 && (
          // Waiting work and nobody able to take it is the one case
          // where this number means something is wrong rather than
          // merely in progress.
          <Chip size="small" label="no agent online to take it" sx={{
            height: 21, fontSize: 11, color: neon.red,
            bgcolor: alpha(neon.red, 0.14),
            border: `1px solid ${alpha(neon.red, 0.5)}` }} />
        )}

        {/* The engagement's gate, not a routing preference: it says
            where this engagement is authorised to test at all, and it
            applies in every routing mode. Rendered `compact` so it
            reads as one more control on this row rather than a block
            underneath -- what it is, not where it sits, is what makes
            it belong here. The explanation is on hover for the same
            reason the routing modes' is. */}
        <Box sx={{ flex: '1 1 300px', maxWidth: 420, minWidth: 180 }}>
          <CountryPicker compact
            label="Countries this engagement may scan"
            help={'Applies in every routing mode. While a list is set, a '
                  + 'target whose country is not known is refused — locate '
                  + 'it from Enumerate, or leave this empty.'}
            available={routing.geoip_available}
            disabled={!canWrite(project)}
            value={routing.scan_countries}
            onChange={(next) => set('scan_countries', { scan_countries: next }, next,
              next.length
                ? `limit scanning to ${next.map((c) => c.toUpperCase()).join(', ')}`
                : 'clear the country limit',
              (r) => r.scan_countries)} />
        </Box>
    </Stack>
  );
}

/** Rename an agent, change where it sits in the running order, or say
 *  which regions it serves.
 *
 *  Both numeric settings only matter in one routing mode each, and the
 *  dialog says which — a priority field on a project running mesh is
 *  a control that does nothing, and leaving the operator to discover
 *  that is how a setting gets blamed for not working. */
/** The Parallel cell: what this ghost runs at once, and who decided.
 *
 *  A component rather than a closure inside `renderCell` because it
 *  needs state, and the state is there to fix a specific bug: the
 *  tooltip used to wrap the whole control, so opening the menu left
 *  the balloon showing on top of the options. The explanation covered
 *  the thing it was explaining.
 *
 *  Nothing to attach the tooltip to instead — here the cell IS the
 *  control — so it is closed explicitly while the menu is open.
 */
function ParallelCell({ eff, own, reason, over, admin, busy, onPick }: {
  eff: number
  own: number | null
  reason: string | null
  over: number | null
  admin: boolean
  busy: boolean
  onPick: (n: number) => void
}) {
  const [menuOpen, setMenuOpen] = useState(false)
  const [hover, setHover] = useState(false)

  const why = own == null
    ? 'This ghost has not reported an assessment of its host yet, so it is held to one task at a time.'
    : `${own} by its own assessment (${reason || 'no reason given'}).`
  const title = (over
    ? `Set to ${over} for this ghost. ${why} `
      + `The number holds the ghost DOWN to at most ${over}; if its own `
      + `assessment is higher, that runs instead. The engagement ceiling `
      + `still applies on top, so the effective number is ${eff}.`
    : `${why} The project's ceiling and that are combined, and the lower runs.`)
    + ' Changing this is pushed to the ghost on its next heartbeat.'

  if (!admin) {
    return (
      <Tooltip title={title}>
        <Box sx={{ color: eff > 1 ? neon.green : neon.muted, fontWeight: 600 }}>
          {eff}
        </Box>
      </Tooltip>
    )
  }
  return (
    <Tooltip title={title} open={hover && !menuOpen}
      onOpen={() => setHover(true)} onClose={() => setHover(false)}>
      <Stack direction="row" spacing={0.6} sx={{
        alignItems: "center"
      }}>
        <Select size="small" variant="standard" disableUnderline
          value={over ?? 0}
          open={menuOpen}
          data-pending={busy ? 'true' : undefined}
          onOpen={() => setMenuOpen(true)}
          onClose={() => setMenuOpen(false)}
          onChange={(e) => onPick(Number(e.target.value))}
          renderValue={() => (
            // While the pick is in flight, the pick is what shows (and
            // faded): the effective number needs the server's ceiling,
            // which arrives with the answer and then replaces it.
            <Box component="span" sx={{
              color: eff > 1 ? neon.green : neon.muted, fontWeight: 600,
              opacity: busy ? 0.6 : 1 }}>
              {busy && over ? over : eff}{over ? '' : ' auto'}
            </Box>
          )}
          sx={{ fontSize: 12, color: neon.text,
                '& .MuiSelect-select': { py: 0 } }}>
          {/* 0 is the way back to automatic. `null` in a PATCH body
              means "not supplied", so undo needs a value. */}
          <MenuItem value={0} sx={{ fontSize: 12 }}>Auto</MenuItem>
          {[1, 2, 4, 6, 8, 10, 12, 16, 24, 32].map((n) => (
            <MenuItem key={n} value={n} sx={{ fontSize: 12 }}>{n}</MenuItem>
          ))}
        </Select>
        {!busy && over != null && over !== eff && (
          // The engagement ceiling is biting. Said here rather than
          // only in the tooltip: a ghost showing 5 when somebody
          // picked 16 looks broken otherwise.
          <Tooltip title={`Picked ${over}; the engagement ceiling holds it to ${eff}.`}>
            <Chip size="small" label="capped" sx={{
              height: 16, fontSize: 9, color: neon.yellow,
              bgcolor: alpha(neon.yellow, 0.14) }} />
          </Tooltip>
        )}
      </Stack>
    </Tooltip>
  );
}


/** Listeners this ghost was asked for and could not bind.
 *
 *  `failed` only -- `pending` means the ghost has not reported yet,
 *  which is a third answer and not a quiet failure. Showing a
 *  warning for one would train an operator to ignore the warning
 *  that matters. */
function failedHere(rows: C2Listener[]): C2Listener[] {
  return rows.filter((l) => l.enabled && l.state === 'failed')
}

function EditAgentDialog({ project, agent, mode, geoipAvailable, onClose }: {
  project: string; agent: GhostAgent; mode?: string
  /** False when geolocation is off or no GeoLite2 database is on
   *  disk; the country control is disabled and says so. */
  geoipAvailable: boolean
  onClose: () => void
}) {
  const qc = useQueryClient()
  const [name, setName] = useState(agent.name)
  const [priority, setPriority] = useState(String(agent.priority))
  const [regions, setRegions] = useState((agent.regions ?? []).join(', '))
  const [countries, setCountries] = useState<string[]>(agent.scan_countries ?? [])
  const [notes, setNotes] = useState('')
  // The decoy page. Defaults from the row (on at 9443 unless an older
  // build has not reported). `welcomePort` is a string so the field can
  // be emptied while typing; parsed on save.
  const [welcomeOn, setWelcomeOn] = useState(agent.welcome_enabled ?? true)
  const [welcomePort, setWelcomePort] = useState(
    String(agent.welcome_port ?? 9443))

  // The ports this ghost holds for callbacks. Read from the C2
  // listener list rather than from the agent row: a listener is its
  // own record (which Ghost, which port, and what the Ghost managed
  // to do about it), and duplicating it onto the agent would be two
  // places to keep in step.
  const listeners = useQuery({
    queryKey: ['c2-listeners', project],
    queryFn: () => api.c2Listeners(project),
  })
  const mine = useMemo(
    () => (listeners.data ?? []).filter((l) => l.agent_id === agent.id),
    [listeners.data, agent.id])
  const [tcp, setTcp] = useState<number[] | null>(null)
  const [udp, setUdp] = useState<number[] | null>(null)
  // null until the server's list has loaded, so saving the dialog
  // before it arrives cannot send an empty list -- which is
  // DECLARATIVE and would close every port this ghost holds.
  useEffect(() => {
    if (!listeners.data) return
    setTcp((cur) => cur ?? mine.filter((l) => l.protocol === 'tcp')
      .map((l) => l.port))
    setUdp((cur) => cur ?? mine.filter((l) => l.protocol === 'udp')
      .map((l) => l.port))
  }, [listeners.data, mine])

  const rotate = useMutation({
    mutationFn: () => api.reenrollAgent(project, agent.id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['ghost-agents', project] }),
  })

  const save = useMutation({
    mutationFn: () => api.patchAgent(project, agent.id, {
      name: name.trim() || undefined,
      priority: Number.isFinite(Number(priority)) ? Number(priority) : undefined,
      // Sent even when empty: clearing the box is how an agent stops
      // serving a region, so an empty string has to reach the server
      // rather than being treated as "no change".
      regions,
      // Sent even when empty, for the same reason as `regions`:
      // emptying the list is how a ghost goes back to taking work
      // anywhere, and "no change" would make that impossible.
      scan_countries: countries,
      notes: notes.trim() || undefined,
      // Omitted while the list is still loading -- see the note on
      // the state above. Sent even when empty otherwise, because
      // emptying the box is how the last listener is removed.
      ...(tcp === null ? {} : { listen_tcp: tcp }),
      ...(udp === null ? {} : { listen_udp: udp }),
      welcome_enabled: welcomeOn,
      // Only when it parses to a sane port; an empty or junk box leaves
      // the port unchanged rather than sending 0 (which would disable it).
      ...(Number.isInteger(Number(welcomePort))
          && Number(welcomePort) >= 1 && Number(welcomePort) <= 65535
          ? { welcome_port: Number(welcomePort) } : {}),
    }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['ghost-agents', project] })
      qc.invalidateQueries({ queryKey: ['c2-listeners', project] })
      onClose()
    },
  })

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ color: neon.cyan }}>{agent.name}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 0.5 }}>
          <TextField size="small" label="Name" value={name} autoFocus
            helperText="What it is called here. Where it sits, not what it is."
            onChange={(e) => setName(e.target.value)} />

          <TextField size="small" label="Priority" value={priority}
            type="number"
            helperText={mode === 'primary'
              ? 'Lower goes first. This project runs primary routing, so this decides who serves.'
              : `Lower goes first — but only in primary routing. This project runs ${mode ?? 'mesh'}, so this has no effect today.`}
            onChange={(e) => setPriority(e.target.value)} />

          <TextField size="small" label="Regions" value={regions}
            placeholder="jp, eu, us-east"
            helperText={mode === 'geo'
              ? 'Comma separated. This project routes by region, so an agent with none set will never be given region-tagged work.'
              : `Comma separated — but only consulted in region routing. This project runs ${mode ?? 'mesh'}, so this agent takes work regardless.`}
            onChange={(e) => setRegions(e.target.value)} />

          {/* Not the same thing as Regions above, and worth the space
              to say so: regions are labels the operator declares on
              both sides and match as strings, while this is checked
              against the country MaxMind resolved the target's
              address to. One is a routing hint, the other is a fact
              about where the packets land. */}
          <CountryPicker
            label="Countries this ghost will scan"
            help={'This ghost only. The engagement has its own list on '
                  + 'the Routing row above, and both have to allow a '
                  + 'target before this ghost takes the work.'}
            available={geoipAvailable}
            value={countries}
            onChange={setCountries} />

          <Divider sx={{ borderColor: alpha(neon.cyan, 0.15) }} />

          {/* Listeners. Here as well as on the C2 page because this
              is where an operator already is when they are setting a
              ghost up, and sending them to another page to finish
              deploying one is how a ghost ends up holding nothing. */}
          <Box>
            <Typography sx={{ fontFamily: `'Orbitron', sans-serif`,
                              fontSize: 11, letterSpacing: '0.12em',
                              textTransform: 'uppercase', color: neon.cyan,
                              mb: 0.8 }}>
              Callback listeners
            </Typography>
            <Typography sx={{ fontSize: 11.5, color: neon.muted,
                              lineHeight: 1.6, mb: 1.4 }}>
              Ports this ghost holds open so a payload has somewhere to
              call back to. It picks them up on its next heartbeat, and
              the C2 page says whether each one actually bound.
            </Typography>
            <Stack spacing={1.8}>
              <PortPicker label="TCP ports" value={tcp ?? []}
                disabled={tcp === null}
                help={tcp === null ? 'Loading what it holds now…' : undefined}
                onChange={setTcp} />
              <PortPicker label="UDP ports" value={udp ?? []}
                disabled={udp === null}
                help="For a payload that can only reach you over UDP."
                onChange={setUdp} />
            </Stack>
            {failedHere(mine).length > 0 && (
              // A bind that failed is the thing an operator most
              // needs off this screen: the port looks configured and
              // is catching nothing.
              <Alert severity="warning" sx={{ fontSize: 11.5, mt: 1.4 }}>
                {failedHere(mine).map((l) => (
                  <Box key={l.id}>
                    {l.protocol}/{l.port} did not bind
                    {l.state_detail ? ` — ${l.state_detail}` : ''}
                  </Box>
                ))}
              </Alert>
            )}
          </Box>

          <Divider sx={{ borderColor: alpha(neon.cyan, 0.15) }} />

          {/* The decoy page. On by default so a subdomain takeover of
              this Ghost's address can be proved the moment the cloud
              reassigns it; an operator can turn it off or move it off
              9443 where that port is already in use. */}
          <Box>
            <Typography sx={{ fontFamily: `'Orbitron', sans-serif`,
                              fontSize: 11, letterSpacing: '0.12em',
                              textTransform: 'uppercase', color: neon.cyan,
                              mb: 0.8 }}>
              Decoy page
            </Typography>
            <Typography sx={{ fontSize: 11.5, color: neon.muted,
                              lineHeight: 1.6, mb: 1.4 }}>
              A static “Welcome to Oddjob” page, served over HTTP. When
              the Ghost is handed a new public address, Oddjob checks
              whether a client name still resolves to it and fetches this
              page — a match is a subdomain takeover, filed in Collateral
              Damage, and the IP is held so it cannot rotate away.
            </Typography>
            <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
              <FormControlLabel
                control={<Switch size="small" checked={welcomeOn}
                  onChange={(e) => setWelcomeOn(e.target.checked)} />}
                label={<Typography sx={{ fontSize: 12.5 }}>
                  {welcomeOn ? 'Serving' : 'Off'}</Typography>} />
              <TextField size="small" label="Port" value={welcomePort}
                type="number" disabled={!welcomeOn} sx={{ width: 120 }}
                onChange={(e) => setWelcomePort(e.target.value)} />
            </Stack>
          </Box>

          <Divider sx={{ borderColor: alpha(neon.cyan, 0.15) }} />
          {!agent.sealed && (
            // The reason most people will press this: an agent
            // enrolled before the channel was encrypted still works,
            // and still reports a client's findings protected only by
            // whatever TLS is in between.
            <Alert severity="warning" sx={{ fontSize: 12 }}>
              This agent is not sealing its traffic. Re-enrolling gives it
              a new keypair and an encrypted channel, and keeps its name,
              history and everything it has found.
            </Alert>
          )}
          <Box>
            <Button size="small" variant="outlined" disabled={rotate.isPending}
              onClick={() => rotate.mutate()}
              sx={{ color: neon.yellow, borderColor: alpha(neon.yellow, 0.5) }}>
              {rotate.isPending ? 'Issuing…' : 'Re-enroll (new keys)'}
            </Button>
            <Box sx={{ color: neon.muted, fontSize: 11, mt: 0.6 }}>
              The key it holds now stops working at once, so it goes
              offline until the new token is redeemed on the host.
            </Box>
          </Box>
          {rotate.data && (
            <Alert severity="success" sx={{ fontSize: 12 }}>
              <Box sx={{ fontFamily: 'ui-monospace, monospace', fontSize: 11.5,
                         wordBreak: 'break-all', mb: 0.8 }}>
                {rotate.data.enroll_token}
              </Box>
              {/* Shown once. The server keeps only a hash. */}
              <Box sx={{ color: neon.muted }}>{rotate.data.instructions}</Box>
            </Alert>
          )}
          {rotate.error ? <Alert severity="error" sx={{ fontSize: 12 }}>
            {String(rotate.error)}</Alert> : null}

          <TextField size="small" label="Add a note" value={notes}
            multiline minRows={2}
            helperText="Why this agent is where it is, for whoever reads this later."
            onChange={(e) => setNotes(e.target.value)} />
        </Stack>
        {save.error ? <Alert severity="error" sx={{ mt: 2 }}>
          {String(save.error)}</Alert> : null}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} sx={{ color: neon.muted }}>Cancel</Button>
        <Button disabled={save.isPending} onClick={() => save.mutate()}
          sx={{ color: neon.green }}>
          {save.isPending ? 'Saving…' : 'Save'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

/**
 * A terminal on a Ghost's own box, in a modal.
 *
 * Opening POSTs for a `pending` host-shell session; the Ghost puts a
 * login-shell PTY on it a beat later and it flips to `open`. The
 * `LiveTerminal` inside is the same one the C2 page uses to work a
 * caught shell -- a real xterm with scrollback, where Ctrl-C works and
 * every keystroke is recorded to the session transcript -- so nothing
 * about the terminal itself is new here; only what it is pointed at is.
 *
 * Closing the modal terminates the session, because the PTY is OUR
 * process on infrastructure we own and must not outlive the window that
 * was watching it. A session the server never heard back on is closed
 * by its own timeout regardless.
 */
/**
 * One Ghost's whole timeline in a modal: the audit trail filtered to it.
 * Both what the Ghost itself did — enrolled, (re)registered, rotated its
 * egress IP, returned a result — and what operators did to it — paused,
 * resumed, killed. Read-only; it refetches while open because a rotation
 * or a result can land mid-read. The chip is green when the Ghost wrote
 * the line and amber when a person did, so "it did X" reads differently
 * from "someone did X to it".
 */
function GhostLogDialog({ project, agent, onClose }: {
  project: string; agent: GhostAgent; onClose: () => void
}) {
  const { data, isLoading, error } = useQuery<GhostLogEntry[]>({
    queryKey: ['ghost-log', project, agent.id],
    queryFn: () => api.ghostLog(project, agent.id),
    refetchInterval: 10000,
  })
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle sx={{ color: neon.cyan, display: 'flex',
        alignItems: 'center', gap: 1 }}>
        <ArticleOutlinedIcon sx={{ fontSize: 20 }} />
        {agent.name} — log
      </DialogTitle>
      <DialogContent dividers>
        {isLoading && (
          <Stack sx={{ py: 4, alignItems: 'center' }}>
            <CircularProgress size={22} />
          </Stack>
        )}
        {error ? <Alert severity="error">{String(error)}</Alert> : null}
        {data && data.length === 0 && (
          <Typography variant="body2" sx={{ color: neon.muted, py: 2 }}>
            Nothing has been recorded for this Ghost yet.
          </Typography>
        )}
        {data && data.length > 0 && (
          <Stack spacing={0}>
            {data.map((e) => (
              <Box key={e.id} sx={{ display: 'flex', gap: 1.5, py: 0.85,
                borderBottom: `1px solid ${alpha(neon.muted, 0.12)}` }}>
                <Tooltip title={e.at ? new Date(e.at).toLocaleString() : ''}>
                  <Typography variant="caption"
                    sx={{ color: neon.muted, minWidth: 84, flexShrink: 0 }}>
                    {ago(e.at)}
                  </Typography>
                </Tooltip>
                <Chip size="small" label={e.action} sx={{ height: 18,
                  fontSize: 10, flexShrink: 0,
                  color: e.by_ghost ? neon.green : neon.yellow,
                  bgcolor: alpha(e.by_ghost ? neon.green : neon.yellow, 0.12) }} />
                <Typography variant="body2" sx={{ color: neon.text }}>
                  {e.detail || '—'}
                </Typography>
              </Box>
            ))}
          </Stack>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} sx={{ color: neon.green }}>Close</Button>
      </DialogActions>
    </Dialog>
  )
}

function GhostShellDialog({ project, agent, onClose }: {
  project: string; agent: GhostAgent; onClose: () => void
}) {
  const qc = useQueryClient()
  const [session, setSession] = useState<C2Session | null>(null)
  const [error, setError] = useState<string | null>(null)
  // Full-screen is a view preference, not shared state: it stays local
  // rather than in the URL, so a link you hand to someone opens the
  // terminal on the same Ghost but lets them size it themselves.
  const [full, setFull] = useState(false)
  const opened = useRef(false)

  // Open exactly once. StrictMode mounts effects twice in dev, and a
  // second POST would open a second shell against the per-ghost cap.
  useEffect(() => {
    if (opened.current) return
    opened.current = true
    let dead = false
    api.c2OpenHostShell(project, agent.id)
      .then((s) => { if (!dead) setSession(s) })
      .catch((e: unknown) => {
        if (!dead) {
          setError(e instanceof Error ? e.message
            : 'could not open a shell on this ghost')
        }
      })
    return () => { dead = true }
  }, [project, agent.id])

  // Poll until the Ghost opens it, so the terminal stops saying
  // "pending". The LiveTerminal's own socket is already connected and
  // will carry bytes the moment the shell is up; this is only so the
  // banner and chip reflect the flip.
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

  const handleClose = () => {
    // Terminate the shell on the way out. Best effort: if the route is
    // gone the server records what it can, and a pending one times out.
    if (session) {
      void api.c2Close(project, session.id)
        .catch(() => { /* already gone, or no route; nothing to do */ })
        .finally(() => { void qc.invalidateQueries({ queryKey: ['c2'] }) })
    }
    onClose()
  }

  return (
    <Dialog open onClose={handleClose} maxWidth="lg" fullWidth
      fullScreen={full}
      slotProps={{ paper: { sx: { height: full ? '100vh' : '82vh',
                          bgcolor: '#07070d',
                          border: `1px solid ${alpha(neon.green, 0.3)}` } } }}>
      <DialogTitle sx={{ display: 'flex', alignItems: 'center', gap: 1,
                         fontSize: 14, color: neon.cyan, py: 1.2 }}>
        <TerminalIcon sx={{ fontSize: 18, color: neon.green }} />
        <Box component="span">Terminal — {agent.name}</Box>
        {session && (
          <Chip size="small" label={session.state === 'pending'
            ? 'starting…' : `session ${session.id}`}
            sx={{ height: 18, fontSize: 9.5, color: neon.muted,
                  border: `1px solid ${alpha(neon.muted, 0.4)}` }} />
        )}
        <Box sx={{ flex: 1 }} />
        <Typography sx={{ fontSize: 10, color: neon.muted, mr: 1 }}>
          this ghost’s own box — commands are recorded
        </Typography>
        <Tooltip title={full ? 'Exit full screen' : 'Full screen'}>
          <IconButton size="small" onClick={() => setFull((v) => !v)}>
            {full
              ? <FullscreenExitIcon sx={{ fontSize: 18, color: neon.cyan }} />
              : <FullscreenIcon sx={{ fontSize: 18, color: neon.cyan }} />}
          </IconButton>
        </Tooltip>
        <IconButton size="small" onClick={handleClose}>
          <CloseIcon sx={{ fontSize: 18 }} />
        </IconButton>
      </DialogTitle>
      <DialogContent sx={{ display: 'flex', flexDirection: 'column',
                           p: 0, minHeight: 0 }}>
        {error && (
          <Alert severity="error" variant="outlined"
            sx={{ m: 2, fontSize: 12 }}>{error}</Alert>
        )}
        {!session && !error && (
          <Stack sx={{ flex: 1, alignItems: 'center', justifyContent: 'center',
                       gap: 1.5, color: neon.muted }}>
            <CircularProgress size={22} sx={{ color: neon.green }} />
            <Typography sx={{ fontSize: 12 }}>
              opening a shell on {agent.name}…
            </Typography>
          </Stack>
        )}
        {session && (
          <Suspense fallback={(
            <Stack sx={{ flex: 1, alignItems: 'center',
                         justifyContent: 'center', color: neon.muted }}>
              <CircularProgress size={22} sx={{ color: neon.green }} />
            </Stack>
          )}>
            <LiveTerminal project={project} session={session} />
          </Suspense>
        )}
      </DialogContent>
    </Dialog>
  )
}

// ------------------------------------------------------------- the view
export function GhostsView({ project, tab: initialTab = 'fleet' }: {
  project: string | null
  /** Which tab to open on. `ghost-debug` used to be its own route
   *  and still resolves, so a bookmark lands on Debug rather than
   *  on a page that no longer exists. */
  tab?: 'fleet' | 'tasks' | 'debug'
}) {
  // The tab lives in the URL. `?tab=debug` is what `/ghost-debug` used
  // to mean, so a bookmark of the old route lands where it always did;
  // clicking a tab writes the same parameter, and Back walks pages,
  // not tabs -- which is why this is a replace, not a push.
  const [tab, setTab] = useTab(GHOST_TABS, initialTab, useRouteParam('tab'))
  const qc = useQueryClient()
  const { canWrite, roleOn, me } = useAuth()
  const [wizard, setWizard] = useState(false)
  // "Deploy a Ghost" is a choice: by hand (the enrollment token and a
  // docker command) or on AWS (Oddjob launches it). The menu's anchor,
  // the provision dialog, and the alert for "no AWS account anywhere".
  const [deployAnchor, setDeployAnchor] = useState<HTMLElement | null>(null)
  const [provisionOpen, setProvisionOpen] = useState(false)
  const [noAwsAlert, setNoAwsAlert] = useState(false)
  const [confirmKill, setConfirmKill] = useState<GhostAgent | null>(null)
  const [proxyFor, setProxyFor] = useState<GhostAgent | null>(null)
  const [editing, setEditing] = useState<GhostAgent | null>(null)
  const [detailFor, setDetailFor] = useState<GhostAgent | null>(null)
  // The per-row actions menu (⋮): its anchor element and which Ghost it
  // was opened for. One menu, repositioned, rather than one per row.
  const [confirmPause, setConfirmPause] = useState<GhostAgent | null>(null)
  // Which Ghost's timeline is open in the log modal, if any.
  const [logFor, setLogFor] = useState<GhostAgent | null>(null)
  // A killed agent leaves the table, because the table answers "what
  // is deployed" and it no longer is. The record stays — it holds the
  // output of scans that ran — so it is hidden rather than deleted,
  // and can be brought back into view.
  const [showKilled, setShowKilled] = useState(false)

  const { data, isLoading, error } = useQuery({
    queryKey: ['ghost-agents', project],
    queryFn: () => api.agents(project as string),
    enabled: !!project,
    // A heartbeat column is a live thing; a stale one is worse than none.
    refetchInterval: 10000,
  })
  const { data: routing } = useQuery({
    queryKey: ['ghost-routing', project],
    queryFn: () => api.ghostRouting(project as string),
    enabled: !!project,
    refetchInterval: 15000,
  })

  // The open terminal lives in the URL (`?shell=<agent id>`), so it is a
  // link you can hand to someone: the page lands on the Ghosts view with
  // the terminal already opening on that Ghost. Opening is a `push` so
  // Back closes the terminal; closing is a `replace` so Back does not
  // walk through every open-and-close. The agent is resolved from the
  // live fleet, so a link to a Ghost that is gone simply opens nothing.
  const routeShell = useRouteParam('shell')
  const shellAgent = useMemo(
    () => (routeShell
      ? (data ?? []).find((a) => String(a.id) === routeShell) ?? null
      : null),
    [routeShell, data])
  const openShell = (a: GhostAgent) =>
    push({ ...parse(window.location.pathname, window.location.search),
           shell: a.id })
  const closeShell = () =>
    replace({ ...parse(window.location.pathname, window.location.search),
              shell: undefined })
  // Which AWS account Deploy with AWS would use, if any. `user` on the
  // project, no secrets: enough to say "site account, us-east-1" before
  // anybody clicks, and to know whether to open the dialog or the alert.
  const { data: effective } = useQuery({
    queryKey: effectiveKey(project ?? ''),
    queryFn: () => api.cloudEffective(project as string),
    enabled: !!project && canWrite(project),
  })
  // One kill path for every ghost. On a cloud ghost the server also
  // terminates the instance and releases its Elastic IP; if AWS refuses,
  // the ghost is still locked out and the row says why (cloud_note).
  const kill = useMutation({
    mutationFn: (id: number) => api.killAgent(project as string, id),
    onSuccess: () => {
      setConfirmKill(null)
      qc.invalidateQueries({ queryKey: ['ghost-agents', project] })
      qc.invalidateQueries({ queryKey: ['ghost-routing', project] })
      qc.invalidateQueries({ queryKey: effectiveKey(project ?? '') })
    },
  })
  // The server requires project admin for the per-ghost PATCH, so the
  // Parallel control is not offered to anyone else — a dropdown that
  // answers 403 teaches people the app is broken.
  const admin = roleOn(project ?? null) === 'admin'

  // The per-row toggles — Parallel, IP hold, pause/resume, proxying —
  // are optimistic (`lib/optimistic.ts`): the row changes on the click,
  // the request follows, and a failure puts it back with an alert that
  // names the ghost and the reason. Each answer is a single AgentOut,
  // and ONLY the fields that control owns are copied from it into the
  // fleet list: a single-agent answer does not carry the list's
  // per-row task counts, and spreading the whole object over the row
  // would zero them until the next poll.
  //
  // Parallel used to be deliberately NOT optimistic, because the
  // server applies the project ceiling on top and showing the picked
  // number until a refetch contradicted it read as "running 16". The
  // answer's `max_parallel` is the effective number with the ceiling
  // applied, and it replaces the optimistic one the moment it arrives —
  // the "capped" chip then says why the two differ.
  const opt = useOptimistic()
  const gkey = (id: number, f: string) => `ghost:${project}:${id}:${f}`
  const patchRow = (id: number, fields: Partial<GhostAgent>) =>
    qc.setQueryData<GhostAgent[]>(['ghost-agents', project], (rows) =>
      rows?.map((r) => (r.id === id ? { ...r, ...fields } : r)))
  const ghostToggle = <V,>(row: GhostAgent, f: string, next: V, label: string,
                           send: () => Promise<GhostAgent>,
                           take: (a: GhostAgent) => Partial<GhostAgent>,
                           reconcile: (a: GhostAgent) => V,
                           after?: (a: GhostAgent) => void) =>
    void opt.run({
      key: gkey(row.id, f), next, label: `${label} on ${row.name}`, send,
      reconcile,
      onSuccess: (a) => { patchRow(row.id, take(a)); after?.(a) },
      onSettled: () => void qc.invalidateQueries({ queryKey: ['ghost-agents', project] }),
    })

  // Enabling opens the setup straight away: the credential is shown
  // exactly once, and a dialog you have to go and find afterwards is
  // one whose secret ends up written down somewhere worse.
  //
  // Optimistic like the rest: the icon turns on at once. The setup
  // dialog still waits for the answer, because the answer is what
  // carries the state it shows.
  const enableProxy = (row: GhostAgent) => ghostToggle(
    row, 'proxy', true, 'turn proxying on',
    () => api.setGhostProxy(project as string, row.id, true),
    (a) => ({ proxy_enabled: a.proxy_enabled, proxy_connected: a.proxy_connected }),
    (a) => a.proxy_enabled,
    (a) => {
      void qc.invalidateQueries({ queryKey: ['agents'] })
      if (a.proxy_enabled) setProxyFor(a)
    })
  // Cloud ghosts. Cycling is `user` on the project (moving an address a
  // target has learned is routine). Terminating is the kill above.
  const cycleIp = useMutation({
    mutationFn: (id: number) => api.cycleCloudIp(id),
    onSettled: () => qc.invalidateQueries({ queryKey: ['ghost-agents', project] }),
  })
  // Stop accepting work / resume. Reversible, non-destructive, and `user`
  // on the project — pausing a box for a moment is routine, not the admin
  // decision that killing is. The `pause` flag decides the direction so
  // one control toggles. Closes the actions menu either way.
  //
  // The confirm stays — pausing a box is a decision worth one more
  // click — but confirming now closes the dialog and flips the row at
  // once, rather than holding the dialog open on "Pausing…" for as
  // long as the server takes.
  const pauseResume = (row: GhostAgent, pause: boolean) => {
    setConfirmPause(null)
    ghostToggle(row, 'paused', pause,
      pause ? 'stop accepting work' : 'resume',
      () => (pause ? api.pauseAgent : api.resumeAgent)(project as string, row.id),
      (a) => ({ paused: a.paused, paused_at: a.paused_at }),
      (a) => a.paused)
  }
  // `null` is "automatic"; the server's 0 means the same and comes back
  // as null in `parallel_override`.
  const setParallel = (row: GhostAgent, n: number) => ghostToggle(
    row, 'parallel', n === 0 ? null : n,
    `set Parallel to ${n === 0 ? 'auto' : n}`,
    () => api.patchAgent(project as string, row.id, { parallel_override: n }),
    (a) => ({ parallel_override: a.parallel_override, max_parallel: a.max_parallel }),
    (a) => a.parallel_override)
  // Pin the egress IP by hand so it will not rotate — the manual twin of
  // the holds a takeover and an open C2 listener place automatically —
  // or release a hold a confirmed subdomain takeover or an operator
  // placed, freeing it to rotate again. Releasing does not lift a live
  // C2-listener hold. `user` on the project, like cycling.
  //
  // The hold is shown by `ip_hold_at`, so the optimistic value is that
  // field: a placeholder timestamp to hold, null to release.
  const toggleHold = (row: GhostAgent, hold: boolean) => ghostToggle(
    row, 'ip_hold', hold ? new Date().toISOString() : null,
    hold ? 'hold the IP' : 'release the IP hold',
    () => (hold ? api.setIpHold : api.clearIpHold)(project as string, row.id),
    (a) => ({ ip_hold: a.ip_hold, ip_hold_at: a.ip_hold_at,
              ip_hold_reason: a.ip_hold_reason }),
    (a) => a.ip_hold_at)

  // The fleet as the table shows it: the server's rows with any
  // in-flight toggle laid over them. Done once here, so every column
  // and the detail panel read the same answer.
  const all = (data ?? []).map((a) => ({
    ...a,
    paused: opt.value(gkey(a.id, 'paused'), a.paused),
    ip_hold_at: opt.value(gkey(a.id, 'ip_hold'), a.ip_hold_at),
    // The chip follows the click too. A live C2 listener's hold cannot
    // be cleared from here, and if that is what is holding the address
    // the server's answer says so and the chip comes back.
    ip_hold: opt.overridden(gkey(a.id, 'ip_hold'))
      ? opt.value(gkey(a.id, 'ip_hold'), a.ip_hold_at) != null : a.ip_hold,
    parallel_override: opt.value(gkey(a.id, 'parallel'), a.parallel_override),
    proxy_enabled: opt.value(gkey(a.id, 'proxy'), a.proxy_enabled),
  }))
  // The panel follows the live row, so a cycle or a new block shows
  // without closing and reopening it.
  const detail = detailFor
    ? all.find((a) => a.id === detailFor.id) ?? detailFor : null
  const killed = all.filter((a) => a.status === 'disabled')
  const rows = showKilled ? all : all.filter((a) => a.status !== 'disabled')

  const columns: ColumnDef<GhostAgent>[] = [
    {
      // First, not last. These are what an operator came to the row
      // to press, and at the far right of twelve columns they sit
      // past the edge on any normal window -- reachable only by
      // scrolling a table whose horizontal bar is at the bottom of
      // 60vh of rows.
      //
      // Cells are `overflow: hidden`, so a track too short cuts the last
      // button in half SILENTLY -- the width has to fit the widest row.
      // The actions are all inline now (the three-dots menu is gone): an
      // admin on a cloud, shell-capable ghost gets up to seven -- proxy,
      // edit, terminal, IP-hold, pause/resume, log, terminate -- at
      // roughly 30px each plus gaps, so this is widened to 260. A
      // non-admin gets a smaller subset and fits inside it.
      field: 'actions', headerName: '', width: 260, sortable: false,
      filterable: false,
      renderCell: (p) => {
        if (!canWrite(project)) return null
        if (p.row.status === 'disabled' && cloudLive(p.row) && admin) {
          // Killed, but the cloud refused the terminate: the instance is still
          // there (and billing). Killing again retries it.
          return (
            <Tooltip title={'Killed, but its instance was not terminated'
              + (p.row.cloud_note ? ` (${p.row.cloud_note})` : '')
              + ' — kill again to retry the terminate'}>
              <IconButton size="small" onClick={() => setConfirmKill(p.row)}>
                <PowerSettingsNewIcon sx={{ fontSize: 17, color: neon.orange }} />
              </IconButton>
            </Tooltip>
          )
        }
        if (p.row.status === 'disabled') {
          return (
            <Tooltip title="Already killed">
              <Box component="span" sx={{ color: alpha(neon.muted, 0.35),
                                          fontSize: 11 }}>killed</Box>
            </Tooltip>
          )
        }
        const ipHeld = !!p.row.ip_hold_at
        // The manual IP hold only means something on a ghost whose address
        // Oddjob manages, i.e. a cloud one. A hand-deployed ghost's IP is
        // the operator's to pin, so the control is shown greyed, not hidden.
        const canHold = p.row.cloud_account_id != null
        const holdBusy = opt.pending(gkey(p.row.id, 'ip_hold'))
        return (
          <Stack direction="row" spacing={0.2}>
            {/* Proxying, per ghost and off by default. Admin only,
                because this is the difference between a Ghost that
                runs the tasks it is given and one that carries
                arbitrary traffic into the client's network. */}
            {admin && (
              <Tooltip title={p.row.proxy_enabled
                ? (p.row.proxy_connected
                   ? 'Proxying on, tunnel up — open the browser setup'
                   : 'Proxying on, but this Ghost has not dialled in yet')
                : 'Route a browser through this Ghost (SOCKS5)'}>
                <IconButton size="small"
                  onClick={() => {
                    if (p.row.proxy_enabled) { setProxyFor(p.row); return }
                    enableProxy(p.row)
                  }}>
                  <LanIcon sx={{
                    fontSize: 17,
                    color: !p.row.proxy_enabled ? alpha(neon.muted, 0.55)
                      : p.row.proxy_connected ? neon.green : neon.yellow,
                  }} />
                </IconButton>
              </Tooltip>
            )}
            <Tooltip title="Edit this Ghost">
              <IconButton size="small" onClick={() => setEditing(p.row)}>
                <EditIcon sx={{ fontSize: 16, color: neon.cyan }} />
              </IconButton>
            </Tooltip>
            {/* An interactive terminal on the Ghost's OWN box. Admin
                only, and only where the Ghost reported it will serve
                one (host_shell === true) -- a build too old to say is
                `undefined`/`null` and gets no button, because opening a
                session it will never answer is worse than not offering.
                It sits next to the power button, as a login shell and a
                power-off belong together. */}
            {admin && p.row.host_shell === true && (
              <Tooltip title={(p.row.status === 'online' || p.row.status === 'busy')
                ? 'Open an interactive terminal on this Ghost’s own box'
                : 'This Ghost is not online — a terminal would not connect'}>
                <span>
                  <IconButton size="small"
                    disabled={!(p.row.status === 'online'
                                || p.row.status === 'busy')}
                    onClick={() => openShell(p.row)}>
                    <TerminalIcon sx={{ fontSize: 17, color: neon.green }} />
                  </IconButton>
                </span>
              </Tooltip>
            )}
            {/* IP hold. A closed red lock means the egress IP is pinned so
                it will not rotate; an open lock means it is free to. The
                click toggles it. Greyed and inert on a hand-deployed ghost
                (cloud_account_id == null) -- Oddjob does not manage that
                box's address, so there is nothing to hold. */}
            <Tooltip title={!canHold
              ? 'Hand-deployed — Oddjob does not manage this Ghost’s IP, so there is nothing to hold'
              : ipHeld
                ? 'IP held: pinned so it will not rotate. Click to release.'
                : 'IP is free to rotate. Click to pin it (IP Hold).'}>
              <span>
                <IconButton size="small" disabled={!canHold}
                  // Faded while the save is in flight, never disabled:
                  // a second click is a new choice and wins.
                  sx={holdBusy ? { opacity: 0.6 } : undefined}
                  data-pending={holdBusy ? 'true' : undefined}
                  onClick={() => toggleHold(p.row, !ipHeld)}>
                  {ipHeld
                    ? <LockIcon sx={{ fontSize: 17,
                        color: canHold ? neon.red : alpha(neon.muted, 0.35) }} />
                    : <LockOpenIcon sx={{ fontSize: 17,
                        color: canHold ? neon.muted : alpha(neon.muted, 0.35) }} />}
                </IconButton>
              </span>
            </Tooltip>
            {/* Accepting work, or parked. A green play while it is taking
                tasks, a red pause while it is not; clicking either opens a
                confirm rather than toggling on a single press. */}
            <Tooltip title={p.row.paused
              ? 'Not accepting work — click to resume'
              : 'Accepting work — click to stop accepting new work'}>
              <IconButton size="small" onClick={() => setConfirmPause(p.row)}>
                {p.row.paused
                  ? <PauseCircleIcon sx={{ fontSize: 18, color: neon.red }} />
                  : <PlayCircleIcon sx={{ fontSize: 18, color: neon.green }} />}
              </IconButton>
            </Tooltip>
            {/* The Ghost's own timeline. */}
            <Tooltip title="View this Ghost’s log">
              <IconButton size="small" onClick={() => setLogFor(p.row)}>
                <ArticleOutlinedIcon sx={{ fontSize: 17, color: neon.cyan }} />
              </IconButton>
            </Tooltip>
            {/* Destructive terminate: admin-only (the server requires it) and
                behind a confirm, never a hair-trigger icon. On a cloud ghost
                the confirm also terminates the instance and releases its EIP. */}
            {admin && (
              <Tooltip title={p.row.cloud_account_id != null
                ? `Terminate: kill it and terminate its ${providerName(p.row.cloud_provider)} instance`
                : 'Terminate this Ghost'}>
                <IconButton size="small" onClick={() => setConfirmKill(p.row)}>
                  <PowerSettingsNewIcon sx={{ fontSize: 17, color: neon.red }} />
                </IconButton>
              </Tooltip>
            )}
          </Stack>
        )
      },
    },    {
      field: 'name', headerName: 'Ghost', flex: 1.1, minWidth: 150,
      renderCell: (p) => {
        const row = p.row as GhostAgent
        const tip = pressureTooltip(row)
        return (
          <Tooltip title={tip} arrow>
            <Stack direction="row" spacing={0.9} sx={{
              alignItems: "center", cursor: 'pointer',
            }} onClick={() => setDetailFor(row)}>
              <Box sx={{ width: 7, height: 7, borderRadius: '50%', flexShrink: 0,
                bgcolor: STATUS_COLOR[p.row.status] ?? neon.muted,
                boxShadow: glow(STATUS_COLOR[p.row.status] ?? neon.muted, 0.8) }} />
              <Box sx={{ color: neon.pink, fontWeight: 600 }}>{p.value}</Box>
              {/* Online but parked. A separate mark from the status dot,
                  which stays green: a paused Ghost is reachable, it is
                  just taking no new work. */}
              {row.paused && (
                <Tooltip title={`Paused — accepting no new work${
                  row.paused_at ? ` (since ${ago(row.paused_at)})` : ''}`}>
                  <Chip size="small" label="paused" sx={{ height: 17,
                    fontSize: 10, color: neon.yellow,
                    bgcolor: alpha(neon.yellow, 0.12) }} />
                </Tooltip>
              )}
              {/* The egress IP is pinned — a confirmed subdomain takeover
                  is holding it still so the evidence is not rotated away.
                  Clear it from the ⋮ actions menu. */}
              {row.ip_hold && (
                <Tooltip title={row.ip_hold_reason
                  || 'IP on hold — cannot rotate until cleared'}>
                  <Chip size="small" label="IP HOLD" sx={{ height: 17,
                    fontSize: 9.5, fontWeight: 700, letterSpacing: 0.3,
                    color: neon.orange, bgcolor: alpha(neon.orange, 0.14),
                    border: `1px solid ${alpha(neon.orange, 0.5)}` }} />
                </Tooltip>
              )}
            </Stack>
          </Tooltip>
        )
      },
    },
    {
      field: 'hostname', headerName: 'Deployed to', flex: 1.2, minWidth: 160,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => {
        // Nothing is known until it connects. Showing the OS the operator
        // *intended* in this column would be stating a guess as a fact.
        if (!p.value && p.row.cloud_hint) {
          // A cloud ghost this long without first contact will not make
          // it: say so, rather than look pending forever.
          return (
            <Tooltip title={p.row.cloud_hint}>
              <Box component="span" sx={{ color: neon.yellow }}>
                never connected
              </Box>
            </Tooltip>
          )
        }
        if (!p.value) {
          return (
            <Tooltip title="Known once the agent connects for the first time">
              <Box component="span" sx={{ color: alpha(neon.muted, 0.5) }}>
                {p.row.enrolled_pending ? 'awaiting first contact' : '—'}
              </Box>
            </Tooltip>
          )
        }
        // One line: the grid's row height is fixed, and a second line
        // here is in the DOM but clipped — present to a screen reader
        // and invisible to everyone else.
        //
        // `platform` is the binary's own OS. On a Linux container
        // running on Windows it is `linux`, truthfully, and answers a
        // question nobody asked — "Enrolled for Windows, but it
        // reports linux" was a correct statement about the binary and
        // a wrong one about the machine. `host_platform` is the
        // machine, when the agent could establish it.
        const host = p.row.host_platform
        const mismatch = p.row.target_os && p.row.platform &&
                         p.row.target_os !== (host ?? p.row.platform)
        // Worth saying even when it matches what was intended: a
        // container on Windows is a materially different thing to
        // test from, and the two names are both true.
        const layered = host && p.row.platform && host !== p.row.platform
        return (
          <Stack
            direction="row"
            spacing={0.7}
            sx={{
              alignItems: "center",
              minWidth: 0
            }}>
            <Tooltip title={
              `${p.row.platform ?? '?'}/${p.row.arch ?? '?'}` +
              (host ? `\nHost OS: ${OS_LABEL[host] ?? host}` +
                      (p.row.host_platform_source
                        ? ` — ${p.row.host_platform_source}` : '')
                    : '') +
              (p.row.container ? `\nInside a ${p.row.container} container` : '')
            }>
              <Box sx={{ color: neon.cyan, overflow: 'hidden',
                         textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {p.value}
              </Box>
            </Tooltip>
            {layered ? (
              <Tooltip title={`A ${p.row.platform} ${p.row.container ?? 'guest'} on ${OS_LABEL[host!] ?? host}. Both are true: ${p.row.platform} is which binary runs, ${OS_LABEL[host!] ?? host} is which machine this is.`}>
                <Chip size="small"
                  label={`${p.row.platform} on ${OS_LABEL[host!] ?? host}`}
                  sx={{ height: 17, fontSize: 9.5, color: neon.cyan,
                        bgcolor: alpha(neon.cyan, 0.12) }} />
              </Tooltip>
            ) : null}
            {mismatch ? (
              // Worth surfacing rather than hiding in a tooltip: it
              // usually means the wrong binary went to the wrong host.
              <Tooltip title={`Enrolled for ${OS_LABEL[p.row.target_os!] ?? p.row.target_os}, but it is on ${OS_LABEL[host ?? p.row.platform!] ?? (host ?? p.row.platform)}`}>
                <Chip size="small" label={host ?? p.row.platform ?? '?'} sx={{
                  height: 17, fontSize: 9.5, color: neon.yellow,
                  bgcolor: alpha(neon.yellow, 0.14) }} />
              </Tooltip>
            ) : null}
          </Stack>
        );
      },
    },
    {
      // What this ghost is actually running, which is not what the
      // repository is on. A fleet is updated one host at a time and the
      // stragglers are the whole reason to show it per row — Health's
      // card gives the distribution, this says which box to go and fix.
      field: 'version', headerName: 'Version', width: 110,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => {
        // One decision, made once. `splitVersion` also decides what
        // counts as absent — a whitespace-only value is not a version —
        // and a second `!p.value` here would disagree with it on exactly
        // that input and render an empty cell instead of the dash.
        //
        // A `-dev-<timestamp>` build is not a release and must not be
        // read as one. It is marked rather than truncated, because the
        // timestamp is the only thing that identifies which dev build
        // it is.
        const { label, dev } = splitVersion(p.value)
        // Never reported is not "old". A ghost enrolled before version
        // reporting existed, or one that has not called in yet, has not
        // told us anything — and showing a blank beside real versions
        // reads as the lowest one rather than as an absence.
        if (label === null) {
          return (
            <Tooltip title={p.row.enrolled_pending
              ? 'Known once the agent connects for the first time'
              : 'This ghost has not reported a version'}>
              <Box component="span" sx={{ color: alpha(neon.muted, 0.4) }}>—</Box>
            </Tooltip>
          )
        }
        return (
          <Tooltip title={dev
            ? `${p.value}\nA development build, not a release.`
            : p.value}>
            <Stack
              direction="row"
              spacing={0.6}
              sx={{
                alignItems: "center",
                minWidth: 0
              }}>
              <Box sx={{ fontFamily: 'ui-monospace, monospace', fontSize: 12,
                         color: dev ? neon.yellow : neon.text,
                         overflow: 'hidden', textOverflow: 'ellipsis',
                         whiteSpace: 'nowrap' }}>
                {label}
              </Box>
              {dev && (
                <Chip size="small" label="dev" sx={{
                  height: 16, fontSize: 9, color: neon.yellow,
                  bgcolor: alpha(neon.yellow, 0.14) }} />
              )}
            </Stack>
          </Tooltip>
        );
      },
    },
    {
      field: 'ipv6_ok', headerName: 'IPv6', width: 150,
      valueGetter: (_v, row) => row.outbound_ipv6
        ?? (row.ipv6_ok === true ? 'yes' : row.ipv6_ok === false ? 'no' : ''),
      renderCell: (p) => (
        <Tooltip title={p.row.ipv6_note ?? (p.row.ipv6_ok == null
          ? 'This ghost has not said. It gets no work that needs IPv6.' : '')}>
          <Box component="span" sx={{ fontSize: 12,
            fontFamily: 'ui-monospace, monospace',
            color: p.row.ipv6_ok ? neon.text : alpha(neon.muted, 0.6) }}>
            {p.row.ipv6_ok ? (p.row.outbound_ipv6 ?? 'yes')
              : p.row.ipv6_ok === false ? 'no' : '—'}
          </Box>
        </Tooltip>
      ),
    },
    {
      // The agent's own answer, not the source address of its
      // connection. Those differ whenever there is NAT, a proxy or a
      // tunnel in between, and in those cases the observed one is the
      // last hop — 127.0.0.1 through a reverse tunnel — which tells an
      // operator nothing about what the client will see in their logs.
      field: 'outbound_ip', headerName: 'IPv4', width: 150,
      valueGetter: (_v, row) => shownIp(row),
      renderCell: (p) => {
        const own = p.row.outbound_ip
        const seen = p.row.last_ip
        if (!own && !seen) {
          return <Box component="span" sx={{ color: alpha(neon.muted, 0.4) }}>—</Box>
        }
        const others = (p.row.interfaces ?? []).filter((i) => i !== own)
        const differs = own && seen && own !== seen
        const src = p.row.outbound_ip_source
        // The one case that must not look like the others. A Docker
        // bridge address is the same shape as a real egress address,
        // and an operator writing an incident notification off this
        // column would hand the client a number from a private
        // namespace that appears in none of their logs.
        const inner = src === 'container-internal'
        return (
          <Tooltip title={
            (own ? `Reported by the agent: ${own}` +
                   (src ? `  (${IP_SOURCE[src] ?? src})` : '') + '\n' : '') +
            (p.row.outbound_ip_note ? `${p.row.outbound_ip_note}\n` : '') +
            (seen ? `Connection seen from: ${seen}` +
                    (differs ? '  (NAT, proxy or tunnel in between)' : '') : '') +
            (others.length ? `\nAlso on: ${others.join(', ')}` : '')
          }>
            <Stack
              direction="row"
              spacing={0.6}
              sx={{
                alignItems: "center",
                minWidth: 0
              }}>
              <Box sx={{ fontFamily: 'ui-monospace, monospace', fontSize: 12,
                         color: inner ? neon.yellow
                                      : own ? neon.text : alpha(neon.muted, 0.7),
                         overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {shownIp(p.row)}
              </Box>
              {inner && (
                <Chip size="small" label="container" sx={{
                  height: 16, fontSize: 9, color: neon.yellow,
                  bgcolor: alpha(neon.yellow, 0.14) }} />
              )}
              {others.length > 0 && (
                <Box sx={{ color: neon.muted, fontSize: 10.5 }}>
                  +{others.length}
                </Box>
              )}
            </Stack>
          </Tooltip>
        );
      },
    },
    {
      // How the ghost got there: Manual (someone ran the enrollment
      // command) or a cloud's name (Oddjob launched it). The instance details live
      // in the tooltip and the detail panel, not as more text here.
      // There is no "running" chip: the dot beside the name already says
      // whether it is up, and the cycle button says it can move. Only a
      // state worth acting on -- error, still provisioning, going away --
      // and the no-EIP warning are shown; "never connected" is on the
      // Deployed-to cell beside it.
      field: 'cloud_type', headerName: 'Type', width: 170,
      type: 'singleSelect',
      valueOptions: ['Manual', ...PROVIDERS.flatMap(
        (c) => [providerName(c), `${providerName(c)} Autoscale`])],
      valueGetter: (_v, row) => (row.cloud_account_id == null ? 'Manual'
        : `${providerName(row.cloud_provider)}${row.autoscaled ? ' Autoscale' : ''}`),
      renderCell: (p) => {
        const row = p.row as GhostAgent
        const blocks = row.active_blocks ?? []
        const blockChip = blocks.length > 0 && (
          <Tooltip title={
            <Box component="span">
              {blocks.map((b) => (
                <Box key={b.host} component="span" sx={{ display: 'block' }}>
                  {b.host} — {b.waf ?? (b.status ? `HTTP ${b.status}` : 'refused')}
                  {b.evidence ? ` (${b.evidence})` : ''} · since {ago(b.first_seen)}
                </Box>
              ))}
            </Box>
          }>
            <Chip size="small" label={`${blocks.length} blocked`}
              onClick={() => setDetailFor(row)} sx={{
                height: 17, fontSize: 9.5, color: neon.red,
                bgcolor: alpha(neon.red, 0.14) }} />
          </Tooltip>
        )
        if (row.cloud_account_id == null) {
          return (
            <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center', minWidth: 0 }}>
              <Box component="span" sx={{ color: neon.muted, fontSize: 11.5 }}>Manual</Box>
              {blockChip}
            </Stack>
          )
        }
        const state = row.cloud_state ?? 'unknown'
        const color = CLOUD_COLOR[state] ?? neon.muted
        const live = cloudLive(row)
        const busy = (cycleIp.isPending && cycleIp.variables === row.id)
                     || state === 'cycling'
        return (
          <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center', minWidth: 0 }}>
            <Tooltip title={
              <Box component="span" sx={{ whiteSpace: 'pre-line' }}>
                {`${providerName(row.cloud_provider)} instance ${row.cloud_instance_id ?? '?'} in ${row.cloud_region ?? '?'}`
                + ` (${state})\n`
                + `IP cycled ${row.cloud_ip_cycles ?? 0} time(s)`
                + (row.cloud_ip_cycled_at ? `, last ${ago(row.cloud_ip_cycled_at)}` : '')
                + ((row.cloud_cycle_failures ?? 0) > 0
                  ? `\n${row.cloud_cycle_failures} cycle(s) failed in a row; backing off` : '')
                + (row.cloud_note ? `\n${row.cloud_note}` : '')
                + (row.cloud_hint ? `\n${row.cloud_hint}` : '')}
              </Box>}>
              <Box component="span" onClick={() => setDetailFor(row)} sx={{
                color: neon.cyan, fontSize: 11.5, cursor: 'pointer',
                display: 'inline-flex', alignItems: 'center', gap: 0.4 }}>
                <CloudIcon sx={{ fontSize: 14 }} />{providerName(row.cloud_provider)}
                {row.autoscaled ? ' Autoscale' : ''}
              </Box>
            </Tooltip>
            {!['running', 'cycling'].includes(state) && (
              <Chip size="small" label={state} sx={{
                height: 17, fontSize: 9.5, color,
                bgcolor: alpha(color, 0.14) }} />
            )}
            {row.cloud_has_eip === false && live && (
              <Tooltip title={'No reserved address: the region\'s quota was full. On the '
                + 'instance\'s auto-assigned public IP; rotation retries the allocation.'}>
                <Box sx={{ color: neon.yellow, fontSize: 10.5 }}>no fixed IP</Box>
              </Tooltip>
            )}
            {blockChip}
            {live && row.status !== 'disabled' && canWrite(project) && (
              <Tooltip title={`Cycle IP — bind a fresh public address (rotated `
                + `${row.cloud_ip_cycles ?? 0} time(s)`
                + (row.cloud_ip_cycled_at ? `, last ${ago(row.cloud_ip_cycled_at)}` : '')
                + ')'}>
                <span>
                  <IconButton size="small" disabled={busy}
                    onClick={() => cycleIp.mutate(row.id)}>
                    <AutorenewIcon sx={{ fontSize: 16,
                      color: busy ? alpha(neon.muted, 0.5) : neon.yellow }} />
                  </IconButton>
                </span>
              </Tooltip>
            )}
          </Stack>
        )
      },
    },
    {
      field: 'last_seen', headerName: 'Last heartbeat', width: 152,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => (
        <Tooltip title={p.value ? new Date(String(p.value)).toLocaleString() : ''}>
          <Box sx={{ color: STATUS_COLOR[p.row.status] ?? neon.muted }}>
            {p.row.status === 'busy'
              // The number would read as neglect; it is the opposite.
              ? 'running a task'
              : ago(p.value ? String(p.value) : null)}
          </Box>
        </Tooltip>
      ),
    },
    {
      // Several can run at once now, so a count alone stopped being an
      // answer: "3 running" does not say which three, and the reason
      // to look at this column is to find the one that is stuck.
      field: 'running_tasks', headerName: 'Working on', width: 260,
      renderCell: (p) => {
        const running = p.value as number
        const queued = p.row.queued_tasks
        const procs = p.row.running ?? []
        if (!running && !queued) {
          return <Box component="span" sx={{ color: alpha(neon.muted, 0.4) }}>idle</Box>
        }
        if (procs.length) {
          return (
            <Tooltip title={
              <Box component="span">
                {procs.map((r) => (
                  <Box key={r.id} component="span" sx={{ display: 'block' }}>
                    #{r.id} {r.kind} — {r.subject}
                  </Box>
                ))}
                {queued > 0 ? `… and ${queued} queued for this agent` : ''}
              </Box>
            }>
              <Box sx={{ overflow: 'hidden' }}>
                {procs.slice(0, 2).map((r) => (
                  <Box key={r.id} sx={{ fontSize: 11, lineHeight: 1.35,
                                        whiteSpace: 'nowrap',
                                        overflow: 'hidden',
                                        textOverflow: 'ellipsis' }}>
                    <Box component="span" sx={{ color: neon.cyan }}>
                      {r.kind}
                    </Box>
                    <Box component="span" sx={{ color: neon.muted }}>
                      {' '}{r.subject}
                    </Box>
                  </Box>
                ))}
                {(procs.length > 2 || queued > 0) && (
                  <Box sx={{ fontSize: 10.5, color: neon.muted }}>
                    {procs.length > 2 ? `+${procs.length - 2} more running` : ''}
                    {procs.length > 2 && queued > 0 ? ' · ' : ''}
                    {queued > 0 ? `${queued} queued` : ''}
                  </Box>
                )}
              </Box>
            </Tooltip>
          )
        }
        return (
          <Stack direction="row" spacing={0.8} sx={{
            alignItems: "baseline"
          }}>
            {running > 0 && (
              <Tooltip title={`${running} task(s) this agent has taken and is running`}>
                <Box sx={{ color: neon.cyan, fontWeight: 600 }}>
                  {running} running
                </Box>
              </Tooltip>
            )}
            {queued > 0 && (
              // Spelled out rather than a bare "+N". Work addressed to
              // this agent by name sits here until it finishes what it
              // has; an unlabelled number next to another number is a
              // puzzle, not a status.
              <Tooltip title={`${queued} task(s) addressed to this agent by name, waiting for it`}>
                <Box sx={{ color: neon.yellow, fontSize: 11.5 }}>
                  {running > 0 ? '· ' : ''}{queued} queued
                </Box>
              </Tooltip>
            )}
          </Stack>
        );
      },
    },
    {
      // What this agent will run at once, and who decided. Editable,
      // because the alternative was raising the project ceiling to 16,
      // seeing nothing change, and having no way to find out that the
      // box had 900 MB free — or to say "this one box can take more".
      field: 'max_parallel', headerName: 'Parallel', width: 138,
      renderCell: (p) => (
        <ParallelCell
          eff={(p.value as number) ?? 1}
          own={p.row.capacity}
          reason={p.row.capacity_reason}
          over={p.row.parallel_override}
          admin={admin}
          busy={opt.pending(gkey(p.row.id, 'parallel'))}
          onPick={(n) => setParallel(p.row, n)}
        />
      ),
    },
    {
      field: 'completed_tasks', headerName: 'Completed', width: 116,
      renderCell: (p) => {
        const done = p.value as number
        const failed = p.row.failed_tasks
        if (!done && !failed) {
          return <Box component="span" sx={{ color: alpha(neon.muted, 0.4) }}>—</Box>
        }
        return (
          <Stack direction="row" spacing={0.7} sx={{
            alignItems: "baseline"
          }}>
            <Box sx={{ color: done ? neon.green : alpha(neon.muted, 0.5),
                       fontWeight: done ? 600 : 400 }}>
              {done}
            </Box>
            {failed > 0 && (
              // Shown next to the successes, not hidden. An agent with
              // nothing completed and a column of failures reads as
              // idle unless the failures are on screen beside them.
              <Tooltip title={`${failed} task(s) failed on this agent`}>
                <Box sx={{ color: neon.red, fontSize: 11.5 }}>
                  &minus;{failed}
                </Box>
              </Tooltip>
            )}
          </Stack>
        );
      },
    },
    {
      field: 'privileged', headerName: 'Raw sockets', width: 118,
      renderCell: (p) => {
        if (!p.row.hostname) {
          return <Box component="span" sx={{ color: alpha(neon.muted, 0.4) }}>—</Box>
        }
        return p.value
          ? <Chip size="small" label="yes" sx={{ height: 18, fontSize: 10,
              color: neon.green, bgcolor: alpha(neon.green, 0.12) }} />
          : <Tooltip title="masscan will refuse and nmap falls back to connect scans — a different scan from the one asked for">
              <Chip size="small" label="no" sx={{ height: 18, fontSize: 10,
                color: neon.red, bgcolor: alpha(neon.red, 0.12) }} />
            </Tooltip>
      },
    },
    {
      // Not a detail. An agent that is not sealing sends a client's
      // findings over the wire protected only by the transport, and
      // nothing else in this table would say so.
      field: 'sealed', headerName: 'Encrypted', width: 112,
      renderCell: (p) => {
        if (!p.row.has_identity) {
          return (
            <Tooltip title="Enrolled before end-to-end encryption existed; it authenticates with a bearer key and its payload is protected only by TLS. Re-enroll to fix.">
              <Chip size="small" label="legacy" sx={{ height: 18, fontSize: 10,
                color: neon.red, bgcolor: alpha(neon.red, 0.12) }} />
            </Tooltip>
          )
        }
        return p.value ? (
          <Tooltip title="Payload sealed end to end under keys exchanged at enrollment — unreadable even to a TLS-terminating proxy in between">
            <Chip size="small" label="sealed" sx={{ height: 18, fontSize: 10,
              color: neon.green, bgcolor: alpha(neon.green, 0.12) }} />
          </Tooltip>
        ) : (
          <Tooltip title="Signed but not sealed: results are protected only by whatever TLS is between this agent and Oddjob. Re-enroll to establish an encrypted channel.">
            <Chip size="small" label="TLS only" sx={{ height: 18, fontSize: 10,
              color: neon.yellow, bgcolor: alpha(neon.yellow, 0.14) }} />
          </Tooltip>
        )
      },
    },
    {
      field: 'regions', headerName: 'Regions', width: 134,
      sortable: false,
      valueGetter: (v) => (v as string[] | undefined)?.join(', ') ?? '',
      renderCell: (p) => {
        const set = (p.row.regions ?? []) as string[]
        if (set.length) {
          return <Box sx={{ color: neon.purple, fontSize: 12 }}>{set.join(', ')}</Box>
        }
        // "all" is true in mesh and primary, where regions are never
        // consulted. It is false in geo, where an agent with none set
        // matches no region-tagged task at all — labelling that "all"
        // would be a lie in precisely the mode the field exists for.
        if (routing?.mode === 'geo') {
          return (
            <Tooltip title="This project routes by region and this agent serves none, so it will never be given region-tagged work. Edit it to set some.">
              <Chip size="small" label="none set" sx={{ height: 18, fontSize: 10,
                color: neon.red, bgcolor: alpha(neon.red, 0.12) }} />
            </Tooltip>
          )
        }
        return (
          <Tooltip title="No regions set, and this project does not route by region — so it is eligible for anything.">
            <Box sx={{ color: neon.muted, fontSize: 12 }}>all</Box>
          </Tooltip>
        )
      },
    },
  ]

  if (!project) {
    return (
      <Box sx={{ p: 2, flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
        {me?.user.is_site_admin && <Tabs value={tab === 'traffic' ? 'traffic' : 'fleet'}
          onChange={(_, v) => setTab(v)} sx={{ mb: 1, flexShrink: 0 }}>
          <Tab value="fleet" label="Fleet" sx={TAB_SX} />
          <Tab value="traffic" label="Traffic" sx={TAB_SX} />
        </Tabs>}
        {me?.user.is_site_admin && tab === 'traffic' ? <GhostTrafficPanel key="all" /> : <Alert severity="info">
          A Ghost belongs to exactly one project — its key works only there,
          its tasking comes only from there, and its results import only
          there. Pick a project to see or deploy one.
        </Alert>}
      </Box>
    )
  }

  return (
    // A flex column so each tab's table fills the remaining viewport
    // height and scrolls internally rather than making the page scroll.
    // `DataTable` is built to be a flex child -- `flex: 1; min-height: 0;
    // overflow: hidden` -- and in a plain block those do nothing:
    // `flex` is ignored outside a flex container, `overflow: hidden`
    // then clips, and the grid inside asks for `height: 100%` of a
    // parent that has no definite height. The result was a table cut
    // off with no way to scroll to the rest of the fleet, which is
    // what this is fixing. It only became visible when #38 moved the
    // tables off MUI's DataGrid, which did its own scrolling and did
    // not care what its parent was.
    <Box sx={{ p: 2, flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
      {/* One page, several views of the same fleet: what I have, what it
          is doing, and what it is saying. Debug was a second sidebar
          entry behind a dropdown, which cost a click to reach a view
          an operator checks WHILE a scan is running.
          Tasks sat under the fleet table, which meant scrolling past
          60vh of agents to reach the thing that actually moves.
          Shown to everyone, unlike Debug: what the fleet is running is
          not an admin question, and the strip is no longer admin-only
          because hiding Fleet/Tasks from a reader hid the navigation
          itself. */}
      <Tabs value={!admin && (tab === 'traffic' || tab === 'debug') ? false : tab} onChange={(_, v) => setTab(v)}
        sx={{ minHeight: 34, mb: 1, flexShrink: 0,
              borderBottom: `1px solid ${alpha(neon.purple, 0.25)}` }}>
        <Tab value="fleet" label="Fleet" sx={TAB_SX} />
        <Tab value="tasks" label="Tasks" sx={TAB_SX} />
        {admin && <Tab value="traffic" label="Traffic" sx={TAB_SX} />}
        {admin && <Tab value="debug" label="Debug" sx={TAB_SX} />}
      </Tabs>
      {!admin && (tab === 'traffic' || tab === 'debug') && <Alert severity="info">
        This tab is only available to project administrators.
      </Alert>}
      {admin && tab === 'traffic' && <GhostTrafficPanel key={project} project={project} agents={all} />}
      {admin && tab === 'debug' && (
        <Box sx={{ flex: 1, minHeight: 0, overflowY: 'auto' }}>
          <GhostDebugView project={project} />
        </Box>
      )}
      {tab === 'tasks' && (
        // The routing row comes too, because the queue depth and the
        // rate live on it -- reading a task list without them is the
        // position without the direction.
        <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
          <Routing project={project} routing={routing} />
          <GhostTasksTable project={project} />
        </Box>
      )}
      {tab !== 'fleet' ? null : (
      <>
      <Routing project={project} routing={routing} />
      <AutoscalingPanel project={project} />
      <Box sx={{ flex: 1, minHeight: 320,
                 display: 'flex', flexDirection: 'column' }}>
      <DataTable
        rows={rows}
        columns={columns}
        loading={isLoading}
        error={error as Error | null}
        tableId="ghosts"
        initialSort={{ field: 'name', sort: 'asc' }}
        note={`Each Ghost is sealed to ${project}: it authenticates to this ` +
              `Oddjob alone, takes tasking only from ${project}, and ` +
              `everything it finds imports into ${project}.`}
        extraActions={
          <Stack direction="row" spacing={1} sx={{
            alignItems: "center"
          }}>
            {canWrite(project) && (
              <Button size="small" startIcon={<AddIcon />} endIcon={<ArrowDropDownIcon />}
                onClick={(e) => setDeployAnchor(e.currentTarget)}
                sx={{ color: neon.green }}>
                Deploy a Ghost
              </Button>
            )}
            {killed.length > 0 && (
              <Button size="small" onClick={() => setShowKilled((v) => !v)}
                sx={{ color: neon.muted, fontSize: 11 }}>
                {showKilled
                  ? `hide ${killed.length} killed`
                  : `show ${killed.length} killed`}
              </Button>
            )}
          </Stack>
        }
      />
      </Box>

      </>
      )}

      <Menu anchorEl={deployAnchor} open={!!deployAnchor}
        onClose={() => setDeployAnchor(null)}>
        <MenuItem onClick={() => { setDeployAnchor(null); setWizard(true) }}>
          <ListItemText primary="Deploy manually"
            secondary="Enrollment token and a command to run anywhere"
            slotProps={{ secondary: { sx: { fontSize: 11 } } }} />
        </MenuItem>
        {/* Visible even with no account anywhere: clicking it says where
            to configure one, which a missing menu item never would. */}
        <MenuItem disabled={!!effective?.configured && !admin}
          onClick={() => {
            setDeployAnchor(null)
            if (effective?.configured) setProvisionOpen(true)
            else setNoAwsAlert(true)
          }}>
          <CloudIcon sx={{ fontSize: 18, color: neon.cyan, mr: 1 }} />
          <ListItemText primary="Deploy to the cloud"
            secondary={!effective?.configured
              ? 'No cloud account configured'
              : !admin ? 'Project admin only'
              : `${providerName(effective.provider)} · `
                + `${effective.scope === 'project' ? 'Project' : 'Site'} account · `
                + `${effective.region}`}
            slotProps={{ secondary: { sx: { fontSize: 11 } } }} />
        </MenuItem>
      </Menu>

      {wizard && (
        <DeployWizard project={project} onClose={() => setWizard(false)} />
      )}

      {provisionOpen && effective?.configured && (
        <CloudProvisionDialog project={project} effective={effective}
          onClose={() => setProvisionOpen(false)} />
      )}

      <Dialog open={noAwsAlert} onClose={() => setNoAwsAlert(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ color: neon.yellow, fontSize: 15 }}>No cloud account</DialogTitle>
        <DialogContent>
          <Alert severity="warning" variant="outlined" sx={{ fontSize: 12.5 }}>
            No cloud account is configured. Configure one in Site settings → cloud
            account, or in this project's settings → cloud account.
          </Alert>
          <Stack spacing={0.75} sx={{ mt: 1.5, fontSize: 12.5 }}>
            {me?.user.is_site_admin && (
              <Link component="button" underline="hover" sx={{ textAlign: 'left', color: neon.cyan }}
                onClick={() => { setNoAwsAlert(false)
                  push({ view: 'config', project: null, section: 'aws' }) }}>
                Open Site Config → cloud account
              </Link>
            )}
            {admin && (
              <Link component="button" underline="hover" sx={{ textAlign: 'left', color: neon.cyan }}
                onClick={() => { setNoAwsAlert(false)
                  push({ view: 'settings', project, section: 'aws' }) }}>
                Open {project} settings → cloud account
              </Link>
            )}
            {!admin && !me?.user.is_site_admin && (
              <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
                Ask a site admin or a project admin to configure one.
              </Typography>
            )}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setNoAwsAlert(false)} sx={{ color: neon.muted }}>Close</Button>
        </DialogActions>
      </Dialog>

      {proxyFor && (
        <ProxySetupDialog project={project} agent={proxyFor}
          host={window.location.hostname}
          onClose={() => setProxyFor(null)} />
      )}

      {shellAgent && project && (
        <GhostShellDialog project={project} agent={shellAgent}
          onClose={closeShell} />
      )}

      {editing && (
        <EditAgentDialog project={project} agent={editing}
          mode={routing?.mode}
          geoipAvailable={!!routing?.geoip_available}
          onClose={() => setEditing(null)} />
      )}

      {/* Confirm before parking or un-parking a Ghost. The three-dots menu
          that used to hold this is gone; the row's play/pause icon opens it. */}
      <Dialog open={!!confirmPause} onClose={() => setConfirmPause(null)}>
        <DialogTitle sx={{ color: confirmPause?.paused ? neon.green : neon.yellow }}>
          {confirmPause?.paused
            ? `Resume ${confirmPause?.name}?`
            : `Stop ${confirmPause?.name} accepting work?`}
        </DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ color: neon.text }}>
            {confirmPause?.paused
              ? 'It starts taking queued and new tasking again at its next check-in.'
              : 'It stays online and finishes work it has already started, but takes nothing new until it is resumed.'}
          </Typography>
          {(confirmPause?.running_tasks ?? 0) > 0 && !confirmPause?.paused && (
            <Alert severity="info" sx={{ mt: 1.5, fontSize: 12.5 }}>
              {confirmPause?.running_tasks} task(s) are running now — those are
              left to finish; only new tasking is held.
            </Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirmPause(null)} sx={{ color: neon.muted }}>
            Cancel
          </Button>
          <Button
            onClick={() => confirmPause
              && pauseResume(confirmPause, !confirmPause.paused)}
            sx={{ color: confirmPause?.paused ? neon.green : neon.yellow }}>
            {confirmPause?.paused ? 'Resume' : 'Stop accepting work'}
          </Button>
        </DialogActions>
      </Dialog>

      {logFor && (
        <GhostLogDialog project={project as string} agent={logFor}
          onClose={() => setLogFor(null)} />
      )}

      {detail && (
        <GhostDetailPanel agent={detail} onClose={() => setDetailFor(null)}
          canCycle={canWrite(project)} canKill={admin}
          cycling={cycleIp.isPending && cycleIp.variables === detail.id}
          cycleError={cycleIp.error && cycleIp.variables === detail.id
            ? String(cycleIp.error) : null}
          onCycle={() => cycleIp.mutate(detail.id)}
          onKill={() => setConfirmKill(detail)} />
      )}

      <Dialog open={!!confirmKill} onClose={() => setConfirmKill(null)}>
        <DialogTitle sx={{ color: neon.red }}>
          Kill {confirmKill?.name}?
        </DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ color: neon.text }}>
            Its credential stops working, its queued tasking is cancelled, and
            the next time it checks in it is told to exit.
          </Typography>
          {confirmKill && cloudLive(confirmKill) && (
            <Alert severity="warning" sx={{ mt: 1.5, fontSize: 12.5 }}>
              This is a {providerName(confirmKill.cloud_provider)} ghost: its instance
              {confirmKill.cloud_instance_id ? ` ${confirmKill.cloud_instance_id}` : ''}
              {confirmKill.cloud_region ? ` (${confirmKill.cloud_region})` : ''} is
              terminated and its address released. That cannot be undone.
            </Alert>
          )}
          <Divider sx={{ my: 1.5, borderColor: alpha(neon.cyan, 0.15) }} />
          <Typography variant="body2" sx={{ color: neon.muted }}>
            Everything it has already found stays. This does not delete the
            agent or its scan output — killing it is about stopping the
            process, not discarding the evidence.
          </Typography>
          {(confirmKill?.running_tasks ?? 0) > 0 && (
            <Alert severity="warning" sx={{ mt: 1.5 }}>
              {confirmKill?.running_tasks} task(s) are running right now. Work
              already started is left alone so its result is not lost, but if
              the process dies first that scan will not report.
            </Alert>
          )}
          {kill.error ? <Alert severity="error" sx={{ mt: 1.5 }}>
            {String(kill.error)}</Alert> : null}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirmKill(null)} sx={{ color: neon.muted }}>
            Cancel
          </Button>
          <Button disabled={kill.isPending}
            onClick={() => confirmKill && kill.mutate(confirmKill.id)}
            sx={{ color: neon.red }}>
            {kill.isPending ? 'Killing…' : 'Kill it'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
