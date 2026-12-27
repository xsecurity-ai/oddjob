/**
 * What a site admin needs when something is not working.
 *
 * The answer first: a list of only what needs a person, with the reason and
 * what to do. Then everything that is monitored, one line each, opening to
 * its detail. The server decides the states and the list (`verdict` in
 * routers/health.py), so this page and the MCP tool cannot disagree.
 *
 * The audit log lives here because "when did this start" is the next
 * question after every row above it.
 */
import { ExportMenu } from '../components/ExportMenu'
import type { ExportTable } from '../lib/tableExport'
import { useState, type ReactNode } from 'react'
import {
  Alert, Box, Button, ButtonBase, Chip, CircularProgress, Collapse, IconButton,
  LinearProgress, MenuItem, Paper, Stack, Table, TableBody, TableCell,
  TableContainer, TableHead, TableRow, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import RefreshIcon from '@mui/icons-material/Refresh'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import ExpandLessIcon from '@mui/icons-material/ExpandLess'
import SearchIcon from '@mui/icons-material/Search'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, type AiConnection, type AuditFilter, type HealthBlock, type HealthState,
  type HealthTask, type SiteHealth, type VerdictItem, type WorkerRow,
} from '../lib/api'
import { DataTable } from '../components/DataTable'
import { SubTable, type SubColumn } from '../components/SubTable'
import { neon, glow, themed } from '../theme'

/** Color carries the state, but never alone — the chip is always labelled. */
const STATE: Record<HealthState, { color: string; label: string }> = themed(() => ({
  ok: { color: neon.green, label: 'ok' },
  attention: { color: neon.yellow, label: 'needs attention' },
  failing: { color: neon.red, label: 'failing' },
  // Grey, and worded as facts: neither is a degree of healthy.
  unused: { color: neon.muted, label: 'never used' },
  off: { color: neon.muted, label: 'off' },
}))

function span(seconds?: number | null): string {
  if (seconds === null || seconds === undefined) return '—'
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return `${s}s`
  if (s < 3600) return `${Math.round(s / 60)}m`
  if (s < 86400) return `${Math.round(s / 3600)}h`
  return `${Math.round(s / 86400)}d`
}

const ago = (seconds?: number | null) =>
  seconds === null || seconds === undefined ? 'never' : `${span(seconds)} ago`

function since(iso?: string | null): string {
  return iso ? ago((Date.now() - new Date(iso).getTime()) / 1000) : 'never'
}

function when(iso?: string | null): string {
  if (!iso) return '—'
  try { return new Date(iso).toLocaleString() } catch { return iso }
}

const num = (n?: number | null) => n === null || n === undefined ? '—' : n.toLocaleString()
const gb = (n?: number) => n === undefined ? '—' : `${(n / 1e9).toFixed(0)} GB`

function StateChip({ state }: { state: HealthState }) {
  const s = STATE[state] ?? STATE.unused
  return (
    <Chip size="small" label={s.label}
      sx={{
        height: 20, fontSize: 10, letterSpacing: '0.08em', textTransform: 'uppercase',
        color: s.color, borderColor: alpha(s.color, 0.5),
        backgroundColor: alpha(s.color, 0.12),
      }} variant="outlined" />
  )
}

/** An unreleased build, said in words.
 *
 *  Yellow rather than red: running a dev build is a normal thing to be
 *  doing on a laptop and an alarming thing to be doing in production,
 *  and this component cannot tell which it is looking at. Flagging it
 *  is the job; deciding whether it is a problem is the admin's. */
function DevChip() {
  return (
    // One line, not a wrapped string literal: JSX keeps the newline and
    // the indentation inside an attribute string, so a tidy-looking
    // source wrap renders as a tooltip full of gaps.
    <Tooltip title={'Built from a working tree, not from a release. The number after '
                    + '-dev- is the Unix time of the commit it was built from.'}>
      <Chip size="small" label="dev build" sx={{
        height: 18, fontSize: 9, letterSpacing: '0.08em', textTransform: 'uppercase',
        fontFamily: `'Orbitron', sans-serif`,
        color: neon.yellow, borderColor: alpha(neon.yellow, 0.5),
        backgroundColor: alpha(neon.yellow, 0.12),
      }} variant="outlined" />
    </Tooltip>
  )
}

/** The UI bundle's own version, stamped in at build time (vite.config.ts),
 *  shown beside the server's version on the Server card. Both are built
 *  from one commit in one image, so they normally match; a difference
 *  means the served page is OLDER than the backend — a stale browser cache,
 *  or a frontend baked into an image whose backend was since updated.
 *  Until this line the server version was visible and the UI's was not, so
 *  that staleness could not be seen from inside the app. */
function UiBuildCell({ serverVersion }: { serverVersion: string | null | undefined }) {
  const ui = __UI_VERSION__
  // A mismatch counts only when both are known. "unknown" is a third state,
  // not a disagreement — treating it as one would cry stale on a build whose
  // version simply could not be determined.
  const stale = !!serverVersion && serverVersion !== 'unknown'
    && ui !== 'unknown' && ui !== serverVersion
  return (
    <Stack direction="row" spacing={0.6} sx={{
      alignItems: 'center', flexWrap: 'wrap',
    }}>
      <Box component="span" sx={{
        fontFamily: 'monospace', fontSize: 12,
        color: stale ? neon.yellow : undefined,
      }}>
        {ui || 'unknown'}
      </Box>
      {stale ? (
        <Tooltip title={'This page was built from an older version than the '
                        + 'server is running. Reload (Cmd/Ctrl-Shift-R) to pick up '
                        + 'the current one; if it persists, the deployed image’s '
                        + 'frontend is behind its backend.'}>
          <Chip size="small" label="stale" sx={{
            height: 18, fontSize: 9, letterSpacing: '0.08em', textTransform: 'uppercase',
            fontFamily: `'Orbitron', sans-serif`,
            color: neon.yellow, borderColor: alpha(neon.yellow, 0.5),
            backgroundColor: alpha(neon.yellow, 0.12),
          }} variant="outlined" />
        </Tooltip>
      ) : null}
    </Stack>
  )
}

/** One point in a 24-hour history, as `/api/health/site` returns it. */
export interface HealthPoint {
  t: string
  ok: number
  errors: number
  /** Null for a bucket nobody measured in — a gap, not a zero. */
  latency: number | null
  samples: number
}

/**
 * 24 hours of one number, drawn small.
 *
 * Inline SVG rather than a charting library. This is a public repo
 * for a security tool and the whole thing is forty lines of path
 * arithmetic; a dependency that renders it would be more supply
 * chain than it is worth, and would ship a megabyte to draw a line
 * two centimetres long.
 *
 * **A gap is drawn as a gap.** `latency` is null for a bucket nobody
 * measured in, which is not the same as a bucket that measured zero,
 * and joining across one would draw a dive to the floor that never
 * happened. Bars do not have this problem — nothing sent is
 * genuinely nothing sent — so errors are bars and latency is a line.
 */
function Sparkline({ points, mode, color, label }: {
  points: HealthPoint[]
  mode: 'latency' | 'errors'
  color: string
  label: string
}) {
  const W = 240
  const H = 28
  const vals = points.map((p) =>
    mode === 'latency' ? p.latency : p.errors + p.ok)
  const measured = vals.filter((v): v is number => v !== null)
  if (!measured.length) {
    return (
      <Typography sx={{ fontSize: 10.5, opacity: 0.45, mt: 1 }}>
        {label}: nothing recorded in the last 24 h
      </Typography>
    )
  }
  // Never scale to a flat line's own value — a steady 3 ms would
  // otherwise fill the box and read as a problem.
  const top = Math.max(...measured, mode === 'latency' ? 1 : 1)
  const x = (i: number) => (i / Math.max(points.length - 1, 1)) * W
  const y = (v: number) => H - (v / top) * (H - 2) - 1

  // Split into runs of consecutive measured buckets, so each run is
  // its own path and the gaps between them stay empty.
  const runs: Array<Array<[number, number]>> = []
  let run: Array<[number, number]> = []
  vals.forEach((v, i) => {
    if (v === null) { if (run.length) { runs.push(run); run = [] }; return }
    run.push([x(i), y(v)])
  })
  if (run.length) runs.push(run)

  const peak = Math.max(...measured)
  const errs = points.reduce((n, p) => n + p.errors, 0)

  return (
    <Box sx={{ mt: 1.2 }}>
      <Stack
        direction="row"
        sx={{
          justifyContent: "space-between",
          alignItems: "baseline"
        }}>
        <Typography sx={{ fontSize: 10, opacity: 0.55,
                          letterSpacing: '0.08em',
                          textTransform: 'uppercase' }}>
          {label} · 24 h
        </Typography>
        <Typography sx={{ fontSize: 10, opacity: 0.55 }}>
          {mode === 'latency'
            ? `peak ${peak} ms`
            : `${errs} error${errs === 1 ? '' : 's'}`}
        </Typography>
      </Stack>
      <Box component="svg" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none"
        role="img" aria-label={`${label}, last 24 hours`}
        sx={{ width: '100%', height: H, display: 'block', mt: 0.3,
              overflow: 'visible' }}>
        {mode === 'errors'
          ? points.map((p, i) => {
              const total = p.ok + p.errors
              if (!total) return null
              const bw = Math.max(W / points.length - 1, 1)
              return (
                <g key={p.t}>
                  <rect x={x(i)} y={y(total)} width={bw}
                    height={Math.max(H - 1 - y(total), 0.8)}
                    fill={alpha(color, 0.25)} />
                  {p.errors ? (
                    <rect x={x(i)} y={y(p.errors)} width={bw}
                      height={Math.max(H - 1 - y(p.errors), 0.8)}
                      fill={neon.red} />
                  ) : null}
                </g>
              )
            })
          : runs.map((r, i) => (
              <polyline key={i} fill="none" stroke={color} strokeWidth={1.5}
                vectorEffect="non-scaling-stroke"
                points={r.map(([px, py]) => `${px},${py}`).join(' ')} />
            ))}
      </Box>
    </Box>
  );
}

const AUDIT_COLUMNS = ['at', 'source', 'action', 'username', 'ip', 'method', 'path', 'status', 'ms',
  'project', 'detail']

/** Every entry matching the filters, not the number the table is showing. */
async function auditTable(filter: Parameters<typeof api.auditPage>[0]): Promise<ExportTable> {
  const rows: string[][] = []
  let before: number | undefined
  do {
    const page = await api.auditPage({ ...filter, limit: 1000, before })
    rows.push(...page.entries.map(e => AUDIT_COLUMNS.map(c => String(e[c] ?? ''))))
    before = page.next_before ?? undefined
  } while (before !== undefined)
  return { title: 'audit-log', columns: AUDIT_COLUMNS, rows }
}

/** A row is opened from the verdict by the same name the server gives it. */
const rowKey = (area: string, title: string) => `${area}/${title}`
const domId = (key: string) => `health-${key.replace(/[^a-z0-9]+/gi, '-')}`

/** One monitored thing: its state, its name, one line, and the rest inside. */
function Row({ area, title, block, summary, open, onToggle, children }: {
  area: string
  title: string
  block: HealthBlock
  /** What a working row says. A row that is not ok says what is wrong. */
  summary: ReactNode
  open: Set<string>
  onToggle: (key: string) => void
  children?: ReactNode
}) {
  const key = rowKey(area, title)
  const shown = open.has(key)
  const bad = block.state === 'attention' || block.state === 'failing'
  const quiet = block.state === 'off' || block.state === 'unused'
  return (
    <Box id={domId(key)} sx={{
      borderTop: `1px solid ${alpha(neon.purple, 0.15)}`, scrollMarginTop: 8,
      '&:first-of-type': { borderTop: 0 },
    }}>
      <ButtonBase aria-expanded={shown} onClick={() => onToggle(key)} sx={{
        width: '100%', px: 1.5, py: 0.9, gap: 1.5, textAlign: 'left',
        justifyContent: 'flex-start', flexWrap: { xs: 'wrap', md: 'nowrap' },
        '&:hover, &:focus-visible': { backgroundColor: alpha(neon.cyan, 0.06) },
      }}>
        <Box sx={{ width: 130, flexShrink: 0 }}><StateChip state={block.state} /></Box>
        <Typography sx={{ width: { md: 210 }, flexShrink: 0, fontSize: 13, fontWeight: 600 }}>
          {title}
        </Typography>
        <Typography component="div" sx={{
          flex: { xs: '1 1 80%', md: 1 }, minWidth: 0, fontSize: 12.5, fontVariantNumeric: 'tabular-nums',
          color: bad ? STATE[block.state].color : neon.muted,
        }}>
          {bad || quiet ? block.note ?? block.last_error ?? summary : summary}
        </Typography>
        {shown ? <ExpandLessIcon fontSize="small" /> : <ExpandMoreIcon fontSize="small" />}
      </ButtonBase>
      <Collapse in={shown} mountOnEnter unmountOnExit>
        <Box sx={{ px: 1.5, pb: 1.5, pt: 0.5, pl: { md: '157px' } }}>
          {bad && block.fix ? (
            <Alert severity={block.state === 'failing' ? 'error' : 'warning'}
              sx={{ py: 0, mb: 1, fontSize: 12 }}>{block.fix}</Alert>
          ) : null}
          {!bad && !quiet && block.note ? (
            <Typography sx={{ fontSize: 12, mb: 1 }}>{block.note}</Typography>
          ) : null}
          {children}
          {block.last_error ? (
            <Typography sx={{ fontSize: 11.5, mt: 1, color: neon.muted }}>
              Last error{block.last_error_at ? `, ${since(block.last_error_at)}` : ''}: {block.last_error}
            </Typography>
          ) : null}
        </Box>
      </Collapse>
    </Box>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Paper component="section" aria-label={title} elevation={0} sx={{
      mb: 1.5, borderRadius: 1.5, overflow: 'hidden',
      backgroundColor: alpha(neon.paper, 0.75),
      border: `1px solid ${alpha(neon.purple, 0.3)}`,
    }}>
      <Typography component="h2" sx={{
        px: 1.5, py: 0.8, fontFamily: `'Orbitron', sans-serif`, fontSize: 11,
        letterSpacing: '0.14em', textTransform: 'uppercase', color: neon.cyan,
        backgroundColor: alpha(neon.purple, 0.1),
        borderBottom: `1px solid ${alpha(neon.purple, 0.3)}`,
      }}>{title}</Typography>
      {children}
    </Paper>
  )
}

/** Facts, in columns that line up. */
function Facts({ items }: { items: Array<[string, ReactNode]> }) {
  return (
    <Box component="dl" sx={{
      display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(210px, 1fr))',
      gap: 1, m: 0,
    }}>
      {items.map(([k, v]) => (
        <Box key={k}>
          <Typography component="dt" sx={{ fontSize: 11, color: neon.muted }}>{k}</Typography>
          <Typography component="dd" sx={{
            m: 0, fontSize: 12.5, wordBreak: 'break-word', fontVariantNumeric: 'tabular-nums',
          }}>{v}</Typography>
        </Box>
      ))}
    </Box>
  )
}

/** What needs a person, and nothing else. */
function Verdict({ h, onOpen }: { h: SiteHealth; onOpen: (i: VerdictItem) => void }) {
  const v = h.verdict
  const color = STATE[v.state].color
  const said = [v.failing ? `${v.failing} failing` : '',
                v.attention ? `${v.attention} need${v.attention === 1 ? 's' : ''} attention` : '']
    .filter(Boolean).join(', ')
  return (
    <Paper component="section" aria-label="Verdict" elevation={0} sx={{
      mb: 1.5, borderRadius: 1.5, overflow: 'hidden',
      border: `1px solid ${alpha(color, 0.5)}`, backgroundColor: alpha(color, 0.06),
    }}>
      <Stack direction="row" spacing={1.2} sx={{ alignItems: 'center', px: 1.5, py: 1 }}>
        <Box sx={{ width: 9, height: 9, borderRadius: '50%', background: color,
                   boxShadow: glow(color, 0.9) }} />
        <Typography role="status" sx={{ fontSize: 15, fontWeight: 600, color }}>
          {said || 'Everything in use is working'}
        </Typography>
      </Stack>
      {v.items.map((i) => (
        <ButtonBase key={rowKey(i.area, i.title)} onClick={() => onOpen(i)} sx={{
          width: '100%', px: 1.5, py: 0.9, gap: 1.5, textAlign: 'left',
          justifyContent: 'flex-start', alignItems: 'flex-start',
          flexWrap: { xs: 'wrap', md: 'nowrap' },
          borderTop: `1px solid ${alpha(color, 0.25)}`,
          '&:hover, &:focus-visible': { backgroundColor: alpha(neon.cyan, 0.06) },
        }}>
          <Box sx={{ width: 130, flexShrink: 0 }}><StateChip state={i.state} /></Box>
          <Typography sx={{ width: { md: 210 }, flexShrink: 0, fontSize: 13, fontWeight: 600 }}>
            {i.area === i.title ? i.title : `${i.area}: ${i.title}`}
          </Typography>
          <Box sx={{ flex: { xs: '1 1 100%', md: 1 }, minWidth: 0 }}>
            <Typography sx={{ fontSize: 13 }}>{i.reason}</Typography>
            {i.fix ? (
              <Typography sx={{ fontSize: 12, color: neon.muted }}>{i.fix}</Typography>
            ) : null}
          </Box>
        </ButtonBase>
      ))}
    </Paper>
  )
}

/** Tasks a person may want to stop, with the buttons that do it. */
function TaskList({ tasks, count, label }: {
  tasks: HealthTask[]; count: number; label: string
}) {
  const qc = useQueryClient()
  const act = useMutation({
    mutationFn: ({ t, unpin }: { t: HealthTask; unpin: boolean }): Promise<unknown> =>
      unpin ? api.unpinGhostTask(t.project, t.task_id)
            : api.cancelGhostTask(t.project, t.task_id),
    onSettled: () => qc.invalidateQueries({ queryKey: ['site-health'] }),
  })
  if (!tasks.length) return <Typography sx={{ fontSize: 12 }}>None.</Typography>
  const cols: SubColumn<HealthTask>[] = [
    { key: 'project', header: 'Project', render: (t) => t.project, value: (t) => t.project },
    { key: 'task', header: 'Task', render: (t) => `${t.kind} #${t.task_id}`, value: (t) => t.kind },
    { key: 'ghost', header: 'Ghost', render: (t) => t.ghost ?? 'any', value: (t) => t.ghost },
    { key: 'age', header: 'For', render: (t) => span(t.seconds), value: (t) => t.seconds },
    { key: 'why', header: 'Why', render: (t) => t.reason, value: (t) => t.reason, grow: true },
    { key: 'act', header: 'Actions', render: (t) => (
      <Stack direction="row" spacing={0.5}>
        {t.can_unpin ? (
          <Tooltip describeChild title="Let any Ghost on the project take it">
            <Button size="small" disabled={act.isPending}
              onClick={() => act.mutate({ t, unpin: true })}>Unpin</Button>
          </Tooltip>
        ) : null}
        <Button size="small" color="error" disabled={act.isPending}
          onClick={() => act.mutate({ t, unpin: false })}>Cancel task</Button>
      </Stack>
    ) },
  ]
  return (
    <>
      {act.error ? (
        <Alert severity="error" sx={{ py: 0, mb: 1, fontSize: 12 }}>{act.error.message}</Alert>
      ) : null}
      <SubTable label={label} rows={tasks} columns={cols} rowKey={(t) => t.task_id} />
      {count > tasks.length ? (
        <Typography sx={{ fontSize: 11.5, mt: 0.5, color: neon.muted }}>
          The first {tasks.length} of {num(count)}.
        </Typography>
      ) : null}
    </>
  )
}

const WORKER_COLS: SubColumn<WorkerRow>[] = [
  { key: 'state', header: 'State', render: (w) => <StateChip state={w.state} />, value: (w) => w.state },
  { key: 'label', header: 'Worker', render: (w) => w.label, value: (w) => w.label },
  { key: 'what', header: 'What it does', render: (w) => w.what },
  { key: 'last', header: 'Last result', grow: true,
    render: (w) => w.note ?? w.last ?? 'nothing to report yet' },
  { key: 'at', header: 'When', render: (w) => w.last_at ? since(w.last_at) : '—' },
]

function Workers({ rows, label }: { rows: WorkerRow[]; label: string }) {
  return <SubTable label={label} rows={rows} columns={WORKER_COLS} rowKey={(w) => w.label} />
}

/** The worst of several rows, for the one line that stands for them. */
function together(rows: WorkerRow[]): HealthBlock {
  const bad = rows.find((r) => r.state === 'failing') ?? rows.find((r) => r.state === 'attention')
  if (bad) return { state: bad.state, note: `${bad.label}: ${bad.note ?? 'not working'}`, fix: bad.fix }
  return { state: rows.some((r) => r.state === 'ok') ? 'ok' : 'off', note: null }
}

function connectionLine(c: AiConnection): string {
  const parts = [c.endpoint, c.models.join(', ')]
  if (c.latency_ms !== null) parts.push(`${num(c.latency_ms)} ms`)
  parts.push(`${num(c.calls_24h)} calls and ${num(c.tokens_24h)} tokens today`)
  if (c.errors_24h) parts.push(`${num(c.errors_24h)} of ${num(c.requests_24h)} failed`)
  return parts.join(' · ')
}

const GHOST_COLS = [
  { field: 'name', headerName: 'Ghost', flex: 1, minWidth: 180 },
  { field: 'state', headerName: 'State', width: 110 },
  { field: 'version', headerName: 'Version', width: 170 },
  { field: 'running', headerName: 'Running', width: 100, type: 'number' as const },
  { field: 'seen', headerName: 'Last seen', width: 120 },
  { field: 'missing_tools', headerName: 'Missing tools', flex: 1, minWidth: 160 },
]

export function HealthView() {
  const [open, setOpen] = useState<Set<string>>(new Set())
  const [showAudit, setShowAudit] = useState(false)
  // Beside the button rather than in a toast: three editions can fail in
  // three different ways, and which one did is the whole answer.
  const [geoMsg, setGeoMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const qc = useQueryClient()

  const geoRefresh = useMutation({
    mutationFn: api.refreshGeoip,
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ['site-health'] })
      const bad = Object.entries(r.editions).filter(([, v]) => v !== 'ok')
      setGeoMsg({
        ok: r.ok,
        text: r.ok
          ? `Downloaded ${Object.keys(r.databases).join(', ')}`
          : bad.map(([e, v]) => `${e}: ${v}`).join('; ')
            || 'nothing is configured to download',
      })
    },
    onError: (e: Error) => setGeoMsg({ ok: false, text: e.message }),
  })

  // 15s: fast enough that an admin watching a restart sees it come back,
  // slow enough that leaving the tab open is not a load generator.
  const health = useQuery({
    queryKey: ['site-health'],
    queryFn: api.siteHealth,
    refetchInterval: 15_000,
  })

  if (health.isLoading) {
    return <Box sx={{ p: 4 }}><CircularProgress size={22} /></Box>
  }
  if (!health.data) {
    return (
      <Alert severity="error" sx={{ m: 2 }}>
        Could not read site health: {health.error?.message}
      </Alert>
    )
  }
  const h = health.data
  const { database: db, ghosts: g, maxmind: mm, server: sv, ai, ai_sessions: ses,
          task_failures: tf, imports: im, cloud_loop: cl } = h
  const workers = Object.entries(h.workers)
  const aiWorkers = workers.filter(([, w]) => w.group === 'ai').map(([, w]) => w)
  // The cloud loop has its own section, where it is judged with the accounts.
  const others = workers.filter(([k, w]) => w.group !== 'ai' && k !== 'cloud').map(([, w]) => w)

  const toggle = (key: string) => setOpen((was) => {
    const next = new Set(was)
    if (!next.delete(key)) next.add(key)
    return next
  })
  const goTo = (i: VerdictItem) => {
    const worker = workers.some(([, w]) => w.label === i.title)
    const key = i.title === 'Token budget' ? rowKey('AI', 'Usage')
      : worker ? (i.area === 'AI' ? rowKey('AI', 'AI workers') : rowKey('Background', 'Workers'))
      : rowKey(i.area, i.title)
    setOpen((was) => new Set(was).add(key))
    // After the row has opened, so the scroll lands on where it ends up.
    window.setTimeout(() => document.getElementById(domId(key))
      ?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 60)
  }
  const row = { open, onToggle: toggle }
  const count = (rows: WorkerRow[]) =>
    `${rows.filter((w) => w.running || w.state === 'ok').length} of ${rows.length} running`
  const sends = (b: SiteHealth['slack'] | SiteHealth['smtp']): Array<[string, ReactNode]> => [
    ['Last hour', `${num(b.attempts_1h)} sent, ${num(b.errors_1h)} failed`],
    ['Last day', `${num(b.attempts_24h)} sent, ${num(b.errors_24h)} failed`],
    ['Last success', since(b.last_ok)],
  ]
  const feed = (title: string, f: SiteHealth['cve_feed']) => (
    <Row {...row} area="Integrations" title={title} block={f}
      summary={`${num(f.records)} records, updated ${ago(f.age_seconds)}`}>
      <Facts items={[['Records', num(f.records)], ['Last updated', when(f.synced)],
                     ['Updating now', f.running ? 'yes' : 'no']]} />
    </Row>
  )

  return (
    // Scrolls itself: the app shell does not. `minHeight: 0` as well, or the
    // flex parent sizes this to its content and there is nothing to scroll.
    <Box sx={{ p: 2, flex: 1, minHeight: 0, overflowY: 'auto' }}>
      <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between', mb: 1 }}>
        <Typography component="h1" sx={{
          fontFamily: `'Orbitron', sans-serif`, fontSize: 13, letterSpacing: '0.18em',
          textTransform: 'uppercase', color: neon.cyan, textShadow: glow(neon.cyan, 0.5),
        }}>Site health</Typography>
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
          <Typography sx={{ fontSize: 11.5, color: neon.muted }}>
            checked {when(h.generated_at)}
          </Typography>
          <Tooltip title="Check again now">
            <IconButton size="small" aria-label="Check again now" onClick={() => health.refetch()}>
              <RefreshIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        </Stack>
      </Stack>
      {/* Its height is always taken, so the page does not jump on each poll. */}
      <Box sx={{ height: 2, mb: 1 }}>
        {health.isFetching ? <LinearProgress sx={{ height: 2 }} /> : null}
      </Box>
      {health.error ? (
        <Alert severity="error" sx={{ mb: 1.5 }}>
          The last check failed, so this is from {when(h.generated_at)}: {health.error.message}
        </Alert>
      ) : null}

      <Verdict h={h} onOpen={goTo} />

      <Section title="Core">
        <Row {...row} area="Core" title="Server process" block={sv.event_loop}
          summary={`${sv.version || 'unknown'} · up ${span(sv.uptime_seconds)} · worst delay in the last 5 minutes ${
            sv.event_loop.max_5m_ms === null ? 'not measured yet' : `${num(sv.event_loop.max_5m_ms)} ms`}`}>
          <Facts items={[
            ['Version', (
              <Stack direction="row" spacing={0.6} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
                <span>{sv.version || 'unknown'}</span>{sv.dev ? <DevChip /> : null}
              </Stack>
            )],
            ['UI build', <UiBuildCell serverVersion={sv.version} />],
            ['Started', when(sv.started_at)],
            ['Open live connections', num(sv.sse_subscribers)],
            ['Worst delay, 5 minutes', sv.event_loop.max_5m_ms === null ? '—' : `${num(sv.event_loop.max_5m_ms)} ms`],
            ['Worst delay, 1 hour', sv.event_loop.max_1h_ms === null ? '—' : `${num(sv.event_loop.max_1h_ms)} ms`],
            [`Stalls over ${sv.event_loop.stall_seconds} s since start`, num(sv.event_loop.stalls)],
          ]} />
        </Row>
        <Row {...row} area="Core" title="Database" block={db}
          summary={`${db.latency_ms ?? '—'} ms · ${db.size ?? '—'} · ${
            db.pool ? `${db.pool.checked_out} of ${db.pool.limit} connections in use` : 'no pool'}`}>
          <Facts items={[
            ['Engine', db.dialect ?? '—'], ['Size', db.size ?? '—'],
            ['Connections', db.pool ? `${db.pool.checked_out} in use, ${db.pool.in_pool} idle, ${db.pool.limit} at most` : '—'],
            ...Object.entries(db.rows ?? {}).map(([k, v]) =>
              [k.replace(/_/g, ' '), num(v)] as [string, string]),
          ]} />
          <Sparkline points={h.series?.db ?? []} mode="latency" color={neon.cyan} label="latency" />
        </Row>
        <Row {...row} area="Core" title="Disk" block={sv.disk}
          summary={`${gb(sv.disk.free)} free of ${gb(sv.disk.total)}`}>
          <Facts items={[['Free', gb(sv.disk.free)], ['Total', gb(sv.disk.total)]]} />
        </Row>
      </Section>

      <Section title="AI">
        {ai.connections.map((c) => (
          <Row key={c.id} {...row} area="AI"
            title={`${c.provider} (${c.used_by.slice(0, 3).join(', ')})`}
            block={c} summary={connectionLine(c)}>
            <Facts items={[
              ['Server', c.endpoint], ['Models', c.models.join(', ')],
              ['Used by', c.used_by.join(', ')],
              ['Reachable', c.reachable === null ? 'not checked yet'
                : `${c.reachable ? 'yes' : 'no'}, checked ${since(c.checked_at)}`],
              ['Last success', since(c.last_ok)],
              ['Average response, 1 day', c.latency_ms === null ? '—' : `${num(c.latency_ms)} ms`],
              ['Failed requests', `${num(c.errors_1h)} of ${num(c.requests_1h)} in 1 hour, ${num(c.errors_24h)} of ${num(c.requests_24h)} in 1 day`],
              ['Last hour', `${num(c.calls_1h)} calls, ${num(c.tokens_1h)} tokens`],
              ['Last day', `${num(c.calls_24h)} calls, ${num(c.tokens_24h)} tokens`],
            ]} />
            {c.usage_shared ? (
              <Typography sx={{ fontSize: 11.5, mt: 1, color: neon.muted }}>
                Another connection serves the same model, so calls and tokens
                are counted on both.
              </Typography>
            ) : null}
          </Row>
        ))}
        <Row {...row} area="AI" title="Usage"
          block={ai.connections.length
            ? { state: ai.budget_exhausted.length ? 'attention' : ai.calls_24h ? 'ok' : 'unused',
                note: ai.budget_exhausted.length
                  ? `the task budget is spent on ${ai.budget_exhausted.join(', ')}`
                  : ai.calls_24h ? null : 'no call in the last day' }
            : { state: 'off', note: 'no model is configured; set one in Site Config' }}
          summary={`${num(ai.calls_24h)} calls and ${num(ai.tokens_24h)} tokens in the last day`}>
          {ai.by_kind.length ? (
            <SubTable label="Model calls by purpose" rows={ai.by_kind} rowKey={(k) => k.kind}
              columns={[
                { key: 'kind', header: 'Purpose', render: (k) => k.kind, value: (k) => k.kind, grow: true },
                { key: 'c1', header: 'Calls, 1 h', align: 'right', render: (k) => num(k.calls_1h), value: (k) => k.calls_1h },
                { key: 't1', header: 'Tokens, 1 h', align: 'right', render: (k) => num(k.tokens_1h), value: (k) => k.tokens_1h },
                { key: 'c24', header: 'Calls, 1 d', align: 'right', render: (k) => num(k.calls_24h), value: (k) => k.calls_24h },
                { key: 't24', header: 'Tokens, 1 d', align: 'right', render: (k) => num(k.tokens_24h), value: (k) => k.tokens_24h },
                { key: 'last', header: 'Last call', render: (k) => since(k.last_at), value: (k) => k.last_at },
              ]} />
          ) : null}
        </Row>
        <Row {...row} area="AI" title="Approvals" block={ses}
          summary={`${num(ses.approvals_pending)} waiting for approval · ${
            Object.entries(ses.open).map(([kind, by]) =>
              `${kind}s: ${Object.entries(by).map(([s, n]) => `${n} ${s}`).join(', ')}`).join(' · ')
            || 'nothing open'}`}>
          <Facts items={[
            ['Waiting for approval', num(ses.approvals_pending)],
            ['Oldest request', ago(ses.oldest_approval_seconds)],
            ...Object.entries(ses.open).map(([kind, by]) =>
              [`Open ${kind}s`, Object.entries(by).map(([s, n]) => `${n} ${s}`).join(', ')] as [string, string]),
            ['Ended in the last day', Object.entries(ses.ended_24h)
              .map(([s, n]) => `${n} ${s}`).join(', ') || 'none'],
          ]} />
        </Row>
        <Row {...row} area="AI" title="AI workers" block={together(aiWorkers)}
          summary={count(aiWorkers)}>
          <Workers rows={aiWorkers} label="AI workers" />
        </Row>
      </Section>

      <Section title="Ghosts and queue">
        <Row {...row} area="Ghosts" title="Fleet" block={g}
          summary={`${num((g.by_state.online ?? 0) + (g.by_state.busy ?? 0))} online · ${
            num(g.queue.running)} running · ${num(g.queue.queued)} queued · ${
            num(g.completed_last_hour)} finished in the last hour`}>
          <Typography sx={{ fontSize: 12, mb: 1 }}>
            {num(g.active)} heard from in the last day. Not listed: {num(g.not_listed.disabled)} disabled,
            {' '}{num(g.not_listed.silent_over_a_day)} silent for over a day,
            {' '}{num(g.not_listed.never_connected)} that never connected.
          </Typography>
          {g.ghosts.length ? (
            <Box sx={{ height: '360px', display: 'flex', flexDirection: 'column' }}>
              <DataTable tableId="health-ghosts" siteWideExport columns={GHOST_COLS}
                rows={g.ghosts.map((x) => ({ ...x, seen: ago(x.age_seconds),
                                             version: x.version ?? 'not reported' }))} />
            </Box>
          ) : null}
        </Row>
        <Row {...row} area="Ghosts" title="Versions" block={g.versions}
          summary={g.versions.versions.map((v) => `${v.version} on ${v.count}`).join(' · ')}>
          <Typography sx={{ fontSize: 12, mb: 1 }}>
            Ghosts heard from in the last 24 hours. This server
            is {g.versions.server_version ?? 'unknown'}.
          </Typography>
          <SubTable label="Ghost versions"
            rows={[...g.versions.versions.map((v) => ({ ...v, said: v.version })),
                   ...(g.versions.unreported ? [{ version: '', said: 'not reported', count: g.versions.unreported,
                                                  matches_server: false, dev: false, parsed: false }] : [])]}
            rowKey={(v) => v.said}
            columns={[
              { key: 'v', header: 'Version', grow: true, render: (v) => (
                <Stack direction="row" spacing={0.6} sx={{ alignItems: 'center' }}>
                  <span>{v.said}</span>{v.dev ? <DevChip /> : null}
                </Stack>
              ) },
              { key: 'n', header: 'Ghosts', align: 'right', render: (v) => num(v.count), value: (v) => v.count },
              { key: 'same', header: 'Same as server', render: (v) => v.matches_server ? 'yes' : 'no' },
            ]} />
        </Row>
        <Row {...row} area="Ghosts" title="Waiting work" block={h.waiting_work}
          summary="every queued task has a Ghost that can take it">
          <TaskList {...h.waiting_work} label="Queued tasks no Ghost will take" />
        </Row>
        <Row {...row} area="Ghosts" title="Running work" block={h.stuck_work}
          summary={h.stuck_work.count ? `${h.stuck_work.count} being settled` : 'nothing is stuck'}>
          <TaskList {...h.stuck_work} label="Running tasks that will not finish" />
        </Row>
        <Row {...row} area="Ghosts" title="Failures" block={tf}
          summary={`${num(tf.failed_1h)} of ${num(tf.failed_1h + tf.done_1h)} failed in the last hour · ${
            num(tf.failed_24h)} of ${num(tf.failed_24h + tf.done_24h)} in the last day`}>
          {tf.by_kind.length ? (
            <SubTable label="Task failures by kind" rows={tf.by_kind} rowKey={(k) => k.kind}
              columns={[
                { key: 'kind', header: 'Kind', render: (k) => k.kind, value: (k) => k.kind },
                { key: 'h', header: 'Failed, 1 h', align: 'right', render: (k) => `${num(k.failed_1h)} of ${num(k.failed_1h + k.done_1h)}`, value: (k) => k.failed_1h },
                { key: 'd', header: 'Failed, 1 d', align: 'right', render: (k) => `${num(k.failed_24h)} of ${num(k.failed_24h + k.done_24h)}`, value: (k) => k.failed_24h },
                { key: 'rate', header: 'Rate', align: 'right', render: (k) => `${Math.round(k.rate_24h * 100)}%`, value: (k) => k.rate_24h },
                { key: 'why', header: 'Top reasons', grow: true,
                  render: (k) => k.reasons.map((r) => `${r.reason} (${r.count})`).join(', ') || '—' },
              ]} />
          ) : null}
        </Row>
        <Row {...row} area="Ghosts" title="Imports" block={im}
          summary={`${num(im.queued + im.running)} imports in progress · ${num(im.results_pending)} scan results waiting`}>
          <Facts items={[
            ['Queued', num(im.queued)], ['Running', num(im.running)],
            ['Failed in the last day', num(im.failed_24h)],
            ['Scan results waiting', num(im.results_pending)],
            ['Scan results that failed, 1 day', num(im.results_failed_24h)],
          ]} />
        </Row>
      </Section>

      <Section title="Cloud">
        <Row {...row} area="Cloud" title="Cloud management" block={cl}
          summary={`${num(cl.accounts)} account(s) · last pass ${since(h.workers.cloud?.last_at)}`}>
          <Facts items={[
            ['Accounts', num(cl.accounts)],
            ['Last pass', since(h.workers.cloud?.last_at)],
            ['Last autoscaling pass', since(cl.autoscale.last_finished)],
          ]} />
        </Row>
      </Section>

      <Section title="Integrations">
        <Row {...row} area="Integrations" title="Slack" block={h.slack}
          summary={`${num(h.slack.attempts_24h)} sent in the last day, ${num(h.slack.errors_24h)} failed`}>
          <Facts items={[...sends(h.slack),
            ['Questions from Slack', h.slack_socket.connected ? 'connected' : h.slack_socket.last ?? 'not connected']]} />
          <Sparkline points={h.series?.slack ?? []} mode="errors" color={neon.cyan} label="sends" />
        </Row>
        <Row {...row} area="Integrations" title="Email (SMTP)" block={h.smtp}
          summary={`${num(h.smtp.attempts_24h)} sent in the last day, ${num(h.smtp.errors_24h)} failed`}>
          <Facts items={[['Server', h.smtp.host ?? 'not set'], ...sends(h.smtp)]} />
          <Sparkline points={h.series?.smtp ?? []} mode="errors" color={neon.cyan} label="sends" />
        </Row>
        <Row {...row} area="Integrations" title="MaxMind" block={mm}
          summary={`databases downloaded ${ago(mm.age_seconds as number | undefined)}`}>
          <Facts items={[
            ['License key', mm.configured ? 'set' : 'not set'],
            ['Lookups', mm.enabled ? 'on' : 'off'],
            ...Object.entries(mm.databases).map(([ed, d]) =>
              [ed.replace('GeoLite2-', ''),
               `${(d.size / 1e6).toFixed(1)} MB, downloaded ${since(d.built)}`] as [string, string]),
          ]} />
          <Typography sx={{ fontSize: 11.5, mt: 1, color: neon.muted }}>
            Refreshed on its own once a week while lookups are on.
          </Typography>
          {geoMsg ? (
            <Alert severity={geoMsg.ok ? 'success' : 'error'}
              sx={{ mt: 1, py: 0, fontSize: 12 }}>{geoMsg.text}</Alert>
          ) : null}
          <Tooltip title={mm.configured
            ? 'Downloads the files from MaxMind. No addresses are sent.'
            : 'Set the MaxMind account id and license key in Site Config first.'}>
            <span>
              <Button size="small" variant="outlined" sx={{ mt: 1 }}
                disabled={!mm.configured || geoRefresh.isPending}
                onClick={() => geoRefresh.mutate()}>
                {geoRefresh.isPending ? 'Downloading…' : 'Update databases'}
              </Button>
            </span>
          </Tooltip>
        </Row>
        {feed('CVE feed', h.cve_feed)}
        {feed('Exploit feed', h.exploit_feed)}
      </Section>

      <Section title="Background">
        <Row {...row} area="Background" title="Workers" block={together(others)}
          summary={count(others)}>
          <Workers rows={others} label="Background workers" />
        </Row>
      </Section>

      <Section title="Audit">
        <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center', px: 1.5, py: 1 }}>
          <Button size="small" variant="outlined" aria-expanded={showAudit}
            startIcon={showAudit ? <ExpandLessIcon /> : <ExpandMoreIcon />}
            onClick={() => setShowAudit((v) => !v)}>
            {showAudit ? 'Hide audit log' : 'View audit log'}
          </Button>
          <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
            Newest entry {h.audit.newest ? ago(h.audit.age_seconds) : 'never'}, kept
            for {String(h.audit.retain_days ?? '?')} days
          </Typography>
        </Stack>
        <Collapse in={showAudit} mountOnEnter>
          <Box sx={{ px: 1.5, pb: 1.5 }}><AuditTable /></Box>
        </Collapse>
      </Section>
    </Box>
  )
}

/** The log, searchable. Server-side: the table is capped by retention,
 *  not by what fits in a browser, and filtering 200,000 rows in the
 *  client is how a debugging tool becomes the thing that needs
 *  debugging. */
function AuditTable() {
  const [q, setQ] = useState('')
  const [source, setSource] = useState('')
  const [action, setAction] = useState('')
  const [username, setUsername] = useState('')
  const [hours, setHours] = useState<number | ''>('')
  const [limit, setLimit] = useState(200)

  const filter: AuditFilter = {
    q: q.trim() || undefined,
    source: source || undefined,
    action: action.trim() || undefined,
    username: username.trim() || undefined,
    hours: hours === '' ? undefined : hours,
    limit,
  }

  const log = useQuery({
    queryKey: ['audit', filter],
    queryFn: () => api.auditLog(filter),
  })

  const SOURCES = ['ui', 'backend', 'middleware', 'ghost', 'agent']

  return (
    <Box sx={{ mt: 1.5 }}>
      <Stack
        direction="row"
        sx={{
          flexWrap: "wrap",
          gap: 1,
          alignItems: "center",
          mb: 1
        }}>
        <TextField
          size="small" placeholder="search action, user, detail, path, ip…"
          value={q} onChange={(e) => setQ(e.target.value)}
          sx={{ minWidth: 300, flex: '1 1 300px' }}
          slotProps={{
            input: { startAdornment: <SearchIcon fontSize="small" sx={{ mr: 0.8, opacity: 0.5 }} /> }
          }}
        />
        <TextField select size="small" label="source" value={source}
          onChange={(e) => setSource(e.target.value)} sx={{ minWidth: 130 }}>
          <MenuItem value="">any</MenuItem>
          {SOURCES.map((s) => <MenuItem key={s} value={s}>{s}</MenuItem>)}
        </TextField>
        <TextField size="small" label="action starts with" value={action}
          onChange={(e) => setAction(e.target.value)} sx={{ minWidth: 150 }} />
        <TextField size="small" label="user" value={username}
          onChange={(e) => setUsername(e.target.value)} sx={{ minWidth: 120 }} />
        <TextField select size="small" label="window" value={hours}
          onChange={(e) => setHours(e.target.value === '' ? '' : Number(e.target.value))}
          sx={{ minWidth: 120 }}>
          <MenuItem value="">all</MenuItem>
          <MenuItem value={1}>last hour</MenuItem>
          <MenuItem value={24}>last day</MenuItem>
          <MenuItem value={168}>last week</MenuItem>
        </TextField>
        <TextField select size="small" label="rows" value={limit}
          onChange={(e) => setLimit(Number(e.target.value))} sx={{ minWidth: 100 }}>
          {[100, 200, 500, 1000, 5000].map((n) => <MenuItem key={n} value={n}>{n}</MenuItem>)}
        </TextField>
        {/* The server's CSV carries the same filters, so the file matches
            the table rather than being a second shape of export. */}
        <ExportMenu siteWide getTable={() => auditTable(filter)} />
      </Stack>

      {log.isFetching ? <LinearProgress sx={{ height: 2, mb: 1 }} /> : null}
      {log.error ? (
        <Alert severity="error">{(log.error as Error).message}</Alert>
      ) : null}

      <Typography sx={{ fontSize: 11, opacity: 0.6, mb: 0.8 }}>
        {log.data
          ? `${log.data.entries.length} shown${log.data.next_before ? ' (more available — narrow the search or raise the row count)' : ''}`
          + ` · retained ${log.data.retain_days} days`
          : ''}
      </Typography>

      <TableContainer component={Paper} elevation={0} sx={{
        maxHeight: 520,
        backgroundColor: alpha(neon.paper, 0.6),
        border: `1px solid ${alpha(neon.purple, 0.25)}`,
      }}>
        <Table size="small" stickyHeader>
          <TableHead>
            <TableRow>
              {['when', 'source', 'action', 'user', 'ip', 'status', 'detail'].map((c) => (
                <TableCell key={c} sx={{
                  fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
                  letterSpacing: '0.1em', textTransform: 'uppercase',
                  backgroundColor: alpha(neon.paper, 0.95),
                }}>{c}</TableCell>
              ))}
            </TableRow>
          </TableHead>
          <TableBody>
            {(log.data?.entries ?? []).map((e) => (
              <TableRow key={e.id} hover>
                <TableCell sx={{ fontSize: 11, whiteSpace: 'nowrap' }}>{when(e.at)}</TableCell>
                <TableCell sx={{ fontSize: 11 }}>{e.source}</TableCell>
                <TableCell sx={{ fontSize: 11, whiteSpace: 'nowrap' }}>{e.action}</TableCell>
                <TableCell sx={{ fontSize: 11 }}>{e.username ?? '—'}</TableCell>
                <TableCell sx={{ fontSize: 11 }}>{e.ip ?? '—'}</TableCell>
                <TableCell sx={{ fontSize: 11 }}>
                  {e.status ?? '—'}{e.ms !== null ? ` · ${e.ms}ms` : ''}
                </TableCell>
                <TableCell sx={{ fontSize: 11, maxWidth: 420 }}>
                  {e.detail || e.path || '—'}
                </TableCell>
              </TableRow>
            ))}
            {log.data && log.data.entries.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} sx={{ fontSize: 12, opacity: 0.6, py: 3, textAlign: 'center' }}>
                  Nothing matches. That is a statement about this window and
                  these filters, not about the installation.
                </TableCell>
              </TableRow>
            ) : null}
          </TableBody>
        </Table>
      </TableContainer>
    </Box>
  );
}
