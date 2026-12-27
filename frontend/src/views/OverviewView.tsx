import { useState, type ReactNode } from 'react'
import {
  Alert, Box, Card, CardActionArea, CardContent, CircularProgress, Dialog, DialogContent,
  DialogTitle, IconButton, Stack, Table, TableBody, TableCell, TableHead, TableRow,
  Typography, alpha, MenuItem, TextField,
} from '@mui/material'
import CloseIcon from '@mui/icons-material/Close'
import { useQuery } from '@tanstack/react-query'
import { req } from '../lib/api'
import { neon, glow, themed } from '../theme'
import { FindingCharts, TokenSeries, type Host } from '../components/OverviewCharts'
import { WorldMap, type Arc, type Base, type Point } from '../components/WorldMap'

interface Finding { id: number; title: string; severity: string; host: string; at: string }

interface Overview {
  totals: { projects: number; targets: number; hacked: number; services: number
    open_ports: number; vulns: number; pocs: number
    by_severity: Record<string, number> } | null
  triage: Record<string, number>
  standing: Record<string, number>
  confirmed: Record<string, number>
  confirmed_hosts: Host[]
  tasks: Record<string, number>
  findings: Finding[]
  top: Finding[]
  events: { at: string; kind: string; summary: string; actor: string | null; host: string }[]
  usage: { day: string | null; prompt: number; completion: number; cache_read: number
    calls: number }[]
  ghosts: (Base & { country: string | null })[]
  running: { id: number; kind: string; status: string; subject: string
    ghost: string | null; started_at: string | null }[]
  map: { points: Point[]; arcs: Arc[] }
}

const when = (s: string | null) => (s ? new Date(s).toLocaleString() : '—')
const SEVERITY: Record<string, string> = themed(() => ({
  critical: neon.pink, high: neon.orange, medium: neon.yellow, low: neon.cyan,
}))

function Panel({ title, onOpen, children }: {
  title: string; onOpen: () => void; children: ReactNode }) {
  return (
    <Card variant="outlined" sx={{ minWidth: 0 }}>
      <CardActionArea onClick={onOpen} aria-label={`Open ${title}`} sx={{ px: 2, py: 1 }}>
        <Typography variant="subtitle2" color="text.secondary">{title}</Typography>
      </CardActionArea>
      <Box sx={{ maxHeight: 320, overflow: 'auto', px: 1, pb: 1 }}>{children}</Box>
    </Card>
  )
}

const short = (n: number) => new Intl.NumberFormat(undefined, { notation: 'compact' }).format(n)

function Grid({ head, rows, empty }: { head: string[]; rows: ReactNode[][]; empty: string }) {
  if (!rows.length) return <Typography color="text.secondary">{empty}</Typography>
  return (
    <Table size="small" stickyHeader>
      <TableHead><TableRow>{head.map((h) => <TableCell key={h}>{h}</TableCell>)}</TableRow></TableHead>
      <TableBody>
        {rows.map((r, i) => (
          <TableRow key={i}>{r.map((c, j) => <TableCell key={j}>{c}</TableCell>)}</TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/** Everything at once, refreshed live. Each card opens its detail. */
export function OverviewView({ project }: { project: string | null }) {
  const [open, setOpen] = useState<string | null>(null)
  const [spot, setSpot] = useState<Point | null>(null)
  const q = useQuery({
    queryKey: ['overview', project], refetchInterval: 10_000,
    queryFn: () => req<Overview>('/api/overview'
      + (project ? `?project=${encodeURIComponent(project)}` : '')),
  })
  const d = q.data
  if (q.error) return <Alert severity="error" sx={{ m: 2 }}>{(q.error as Error).message}</Alert>
  if (!d) return <CircularProgress aria-label="Loading overview" sx={{ m: 'auto' }} />

  const t = d.totals
  const sev = d.standing
  const standing = Object.values(sev).reduce((n, v) => n + v, 0)
  const active = (d.tasks.claimed ?? 0) + (d.tasks.running ?? 0)
  const online = d.ghosts.filter((g) => g.online).length
  const tokens = d.usage.reduce((n, u) => n + u.prompt + u.completion, 0)

  const cards: { key: string; title: string; value: ReactNode; sub: string; body: ReactNode }[] = [
    { key: 'tasks', title: 'Active tasks', value: active,
      sub: `${d.tasks.queued ?? 0} queued · ${d.tasks.done ?? 0} done · ${d.tasks.failed ?? 0} failed`
        + (d.tasks.not_tested ? ` · ${d.tasks.not_tested} not tested` : ''),
      body: <Grid empty="Nothing is running."
        head={['Task', 'Kind', 'Subject', 'Ghost', 'Started']}
        rows={d.running.map((r) => [r.id, r.kind, r.subject, r.ghost ?? '—', when(r.started_at)])} /> },
    { key: 'findings', title: 'Findings', value: standing,
      sub: ['critical', 'high', 'medium', 'low'].map((k) => `${sev[k] ?? 0} ${k}`).join(' · '),
      body: <>
        <FindingCharts confirmed={d.confirmed} hosts={d.confirmed_hosts} />
        <Typography variant="body2" sx={{ mb: 1 }}>
          Latest true positive or needs investigating:{' '}
          {d.triage.true_positive ?? 0} true positive · {d.triage.needs_investigating ?? 0} needs
          investigating
        </Typography>
        <Grid empty="No findings yet." head={['Severity', 'Title', 'Host', 'Found']}
          rows={d.findings.map((f) => [f.severity, f.title, f.host, when(f.at)])} />
      </> },
    { key: 'assets', title: 'Targets', value: t?.targets ?? 0,
      sub: `${t?.services ?? 0} services · ${t?.open_ports ?? 0} open · ${t?.hacked ?? 0} compromised`,
      body: <Grid empty="No located assets." head={['Country', 'Addresses', 'Hosts']}
        rows={[...d.map.points].sort((a, b) => b.count - a.count).slice(0, 100)
          .map((p) => [p.country ?? '—', p.count, p.hosts.join(', ')])} /> },
    { key: 'ghosts', title: 'Ghosts', value: `${online}/${d.ghosts.length}`, sub: 'online',
      body: <Grid empty="No ghosts enrolled." head={['Name', 'State', 'Country']}
        rows={d.ghosts.map((g) => [g.name,
          g.online ? (g.busy ? 'online, working' : 'online, idle') : 'offline',
          g.country ?? '—'])} /> },
    { key: 'usage', title: 'LLM tokens (30 days)', value: short(tokens),
      sub: `${d.usage.reduce((n, u) => n + u.calls, 0)} calls`,
      body: <TokenSeries project={project} /> },
    { key: 'activity', title: 'Activity', value: d.events.length,
      sub: d.events[0]?.summary ?? 'quiet',
      body: <Grid empty="Nothing has happened yet." head={['When', 'Kind', 'Host', 'What', 'Who']}
        rows={d.events.map((e) => [when(e.at), e.kind, e.host, e.summary, e.actor ?? '—'])} /> },
  ]
  const topFindings = <Grid empty="No findings yet." head={['Severity', 'Title', 'Host']}
    rows={d.top.map((f) => [
      <Box key="s" component="span" sx={{ color: SEVERITY[f.severity] }}>{f.severity}</Box>,
      f.title, f.host])} />
  const shown = open === 'top' ? { title: 'Top findings', body: topFindings }
    : cards.find((c) => c.key === open)
  const body = (key: string) => cards.find((c) => c.key === key)?.body

  return (
    <Box sx={{ flex: 1, minHeight: 0, overflow: 'auto', p: 1.5 }}>
      <Stack spacing={1.5}>
        <Box sx={{ display: 'grid', gap: 1.5,
                   gridTemplateColumns: 'repeat(auto-fit, minmax(165px, 1fr))' }}>
          {cards.map((c) => (
            <Card key={c.key} variant="outlined">
              <CardActionArea onClick={() => setOpen(c.key)} sx={{ height: '100%' }}>
                <CardContent>
                  <Typography variant="caption" color="text.secondary">{c.title}</Typography>
                  <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 26,
                    color: neon.cyan, textShadow: glow(neon.cyan, 0.4) }}>{c.value}</Typography>
                  <Typography variant="caption" noWrap sx={{ display: 'block' }}>{c.sub}</Typography>
                </CardContent>
              </CardActionArea>
            </Card>
          ))}
        </Box>
        <Box sx={{ height: { xs: 220, md: 460 }, position: 'relative', borderRadius: 1,
                   border: `1px solid ${alpha(neon.cyan, 0.3)}` }}>
          <WorldMap arcs={d.map.arcs} points={d.map.points} ghosts={d.ghosts} onPick={setSpot} />
          <Typography variant="caption" sx={{ position: 'absolute', left: 10, bottom: 8,
            color: '#9fb4e8', pointerEvents: 'none' }}>
            {d.map.arcs.filter((a) => a.live).length} live · {d.map.arcs.length} in the last 30 min
            {!d.map.points.length && ' · no located addresses: set up GeoIP in Site Config'}
          </Typography>
          {/* Every dot, for a keyboard or a screen reader. */}
          {d.map.points.length > 0 && (
            <TextField select size="small" label="Open a location" value=""
              sx={{ position: 'absolute', right: 8, top: 8, width: 210,
                    bgcolor: 'background.paper', borderRadius: 1 }}
              onChange={(e) => setSpot(d.map.points[Number(e.target.value)])}>
              {d.map.points.map((q, i) => (
                <MenuItem key={`${q.lat},${q.lon}`} value={i}>
                  {q.country ?? '—'} · {q.hosts[0]}{q.count > 1 ? ` +${q.count - 1}` : ''}
                </MenuItem>
              ))}
            </TextField>
          )}
        </Box>
        <Box sx={{ display: 'grid', gap: 1.5,
                   gridTemplateColumns: { xs: '1fr', lg: '1fr 1fr' } }}>
          <Panel title="Activity feed" onOpen={() => setOpen('activity')}>
            <Grid empty="Nothing has happened yet." head={['When', 'Host', 'What']}
              rows={d.events.map((e) => [when(e.at), e.host, e.summary])} />
          </Panel>
          <Panel title="Top findings" onOpen={() => setOpen('top')}>{topFindings}</Panel>
        </Box>
        <Panel title="Tasks in progress" onOpen={() => setOpen('tasks')}>
          {body('tasks')}
        </Panel>
      </Stack>
      <Dialog open={!!shown || !!spot} onClose={() => { setOpen(null); setSpot(null) }}
        fullWidth maxWidth="lg">
        <DialogTitle sx={{ display: 'flex', alignItems: 'center' }}>
          <Box sx={{ flex: 1 }}>
            {shown?.title ?? `${spot?.country ?? 'Location'} · ${spot?.count} addresses`}
          </Box>
          <IconButton aria-label="Close" onClick={() => { setOpen(null); setSpot(null) }}>
            <CloseIcon />
          </IconButton>
        </DialogTitle>
        <DialogContent dividers>
          {shown?.body ?? <Grid empty="No hosts." head={['Host']}
            rows={(spot?.hosts ?? []).map((h) => [h])} />}
        </DialogContent>
      </Dialog>
    </Box>
  )
}
