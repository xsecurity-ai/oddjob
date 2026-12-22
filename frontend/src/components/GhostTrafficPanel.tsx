import { useEffect, useState } from 'react'
import {
  Alert, Box, Button, Checkbox, Chip, Dialog, DialogActions, DialogContent,
  DialogTitle, FormControlLabel, MenuItem, Stack, Table, TableBody, TableCell,
  TableContainer, TableHead, TableRow, TextField, ToggleButton, ToggleButtonGroup, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type GhostAgent, type GhostTrafficPolicy, type GhostTrafficTarget, type ProxyConnection } from '../lib/api'
import type { TrafficRelayState } from '../lib/api'
import { humanBytes } from '../lib/evidence'
import { OUTCOMES } from './ProxyConnectionsPanel'

const PAGE = 50
const TRANSPORT = { socks5: 'SOCKS5', http_connect: 'HTTP CONNECT', unknown: 'Unknown' }
const transportLabel = (r: ProxyConnection) => TRANSPORT[r.transport ?? 'unknown']
const destination = (r: ProxyConnection) => r.port
  ? `${r.host.includes(':') ? `[${r.host}]` : r.host}:${r.port}` : r.host
const when = (iso: string) => new Date(iso).toLocaleString()
const asISO = (local: string) => {
  const time = new Date(local)
  return Number.isNaN(time.getTime()) ? undefined : time.toISOString()
}
const decisionLabel = (value: string) => value === 'allowed' ? 'Allowed'
  : value.replace(/^refused_/, 'Refused: ').replaceAll('_', ' ')
const relayLabels: Record<TrafficRelayState, string> = {
  refused: 'Refused', not_relayed: 'Not relayed', transferred: 'Bytes transferred',
  closed_no_bytes: 'Closed without bytes', unobserved: 'Not observed',
}

function Decision({ value }: { value: string }) {
  return <Chip size="small" variant="outlined" label={decisionLabel(value)} title={value}
    sx={{ height: 'auto', py: 0.25, maxWidth: '100%', '& .MuiChip-label': {
      whiteSpace: 'normal', overflowWrap: 'anywhere', fontWeight: 600,
    } }}
    color={value === 'allowed' ? 'success' : value === 'refused_auth' || value === 'refused_command'
      ? 'error' : value.startsWith('refused_') ? 'warning' : 'default'} />
}

const columns = [
  { label: 'Actions', width: '8%', action: true },
  { label: 'Time', width: '14%' }, { label: 'Ghost', width: '12%' },
  { label: 'Destination', width: '19%' }, { label: 'Decision', width: '13%' },
  { label: 'Type', width: '10%' }, { label: 'TLS SNI', width: '14%' },
  { label: 'Up', width: '5%', numeric: true }, { label: 'Down', width: '5%', numeric: true },
]

function TrafficTable({ rows, state, showProject, inspect }: {
  rows: ProxyConnection[]; state: string; showProject: boolean; inspect: (id: number) => void
}) {
  return <TableContainer tabIndex={0} role="region" aria-label="Scrollable proxy connections"
    sx={{ flex: 1, minHeight: 180, border: 1, borderColor: 'divider', borderRadius: 1,
          backgroundColor: 'background.paper' }}>
    <Table stickyHeader size="small" aria-label="Proxy connections"
      sx={{ minWidth: 1080, tableLayout: 'fixed',
            '& td, & th': { px: 1.25, py: 1, borderColor: 'divider', overflowWrap: 'anywhere' },
            '& th': { color: 'text.secondary', bgcolor: 'background.paper', fontWeight: 600 },
            '& td': { fontSize: '0.8125rem' },
            '& .traffic-endpoint': { fontFamily: 'ui-monospace, SFMono-Regular, Consolas, monospace' },
            '& .traffic-bytes': { fontVariantNumeric: 'tabular-nums' },
            '& .traffic-action': { position: 'sticky', left: 0, zIndex: 1, bgcolor: 'background.paper',
                                   borderRight: 1, borderColor: 'divider' },
            '& th.traffic-action': { zIndex: 3 } }}>
      <colgroup>{columns.map(({ label, width }) => <col key={label} style={{ width }} />)}</colgroup>
      <TableHead><TableRow>{columns.map(({ label, numeric, action }) => (
        <TableCell key={label} scope="col" className={action ? 'traffic-action' : undefined}
          align={numeric ? 'right' : 'left'}>{label}</TableCell>
      ))}</TableRow></TableHead>
      <TableBody>
        {!rows.length && <TableRow><TableCell colSpan={columns.length} align="center">
          <Typography color="text.secondary" variant="body2" sx={{ py: 3 }} role="status">{state}</Typography>
        </TableCell></TableRow>}
        {rows.map((row) => <TableRow key={row.id} hover onClick={() => inspect(row.id)} sx={{ cursor: 'pointer' }}>
          <TableCell className="traffic-action"><Button size="small" aria-label={`Inspect connection ${row.id}`}
            onClick={(e) => { e.stopPropagation(); inspect(row.id) }}
            sx={{ minWidth: 0, px: 0.75, textTransform: 'none', fontFamily: 'inherit',
              letterSpacing: 0, whiteSpace: 'nowrap' }}>Inspect</Button></TableCell>
          <TableCell><Box component="time" dateTime={row.at}>{when(row.at)}</Box></TableCell>
          <TableCell>
            {row.agent_name || (row.agent_id ? `Ghost #${row.agent_id}` : '—')}
            {showProject && row.project_code && <Typography component="span" variant="caption"
              color="text.secondary" sx={{ display: 'block' }}>{row.project_code}</Typography>}
          </TableCell>
          <TableCell className="traffic-endpoint">{destination(row) || '—'}</TableCell>
          <TableCell><Decision value={row.outcome} /></TableCell>
          <TableCell>{transportLabel(row)}</TableCell>
          <TableCell className="traffic-endpoint">{row.tls_sni || '—'}</TableCell>
          <TableCell className="traffic-bytes" align="right">{humanBytes(row.bytes_up) || '—'}</TableCell>
          <TableCell className="traffic-bytes" align="right">{humanBytes(row.bytes_down) || '—'}</TableCell>
        </TableRow>)}
      </TableBody>
    </Table>
  </TableContainer>
}

function TargetTable({ rows, state, showProject, open }: {
  rows: GhostTrafficTarget[]; state: string; showProject: boolean; open: (target: GhostTrafficTarget) => void
}) {
  const countLabels = ['Attempts', 'Admitted', 'Refused', 'Transferred', 'Ghosts']
  const headings = ['Target', ...(showProject ? ['Project'] : []), ...countLabels, 'Last seen']
  return <TableContainer tabIndex={0} role="region" aria-label="Scrollable traffic by target"
    sx={{ flex: 1, minHeight: 180, border: 1, borderColor: 'divider', borderRadius: 1,
          bgcolor: 'background.paper' }}>
    <Table stickyHeader size="small" aria-label="Traffic by target"
      sx={{ minWidth: showProject ? 830 : 700, '& td, & th': { px: 1.25, py: 1, overflowWrap: 'anywhere' },
            '& th': { color: 'text.secondary', bgcolor: 'background.paper', fontWeight: 600 } }}>
      <TableHead><TableRow>{headings.map((heading) => <TableCell key={heading} scope="col"
        align={countLabels.includes(heading) ? 'right' : 'left'}>
        {heading}
      </TableCell>)}</TableRow></TableHead>
      <TableBody>
        {!rows.length && <TableRow><TableCell colSpan={headings.length} align="center">
          <Typography role="status" color="text.secondary" variant="body2" sx={{ py: 3 }}>{state}</Typography>
        </TableCell></TableRow>}
        {rows.map((row) => <TableRow hover key={`${row.project_code}:${row.target}`}>
          <TableCell sx={{ width: '33%' }}><Button size="small" onClick={() => open(row)}
            sx={{ textTransform: 'none', fontFamily: 'ui-monospace, monospace', letterSpacing: 0,
                  textAlign: 'left', overflowWrap: 'anywhere', justifyContent: 'flex-start', maxWidth: '100%' }}>
            {row.target}
          </Button></TableCell>
          {showProject && <TableCell>{row.project_code}</TableCell>}
          {[row.connections, row.allowed, row.refused, row.transferred, row.ghosts].map((count, i) => (
            <TableCell key={i} align="right" sx={{ fontVariantNumeric: 'tabular-nums' }}>
              {count.toLocaleString()}
            </TableCell>
          ))}
          <TableCell><Box component="time" dateTime={row.last_seen}>{when(row.last_seen)}</Box></TableCell>
        </TableRow>)}
      </TableBody>
    </Table>
  </TableContainer>
}

export function GhostTrafficPanel({ project, agents = [] }: {
  project?: string; agents?: GhostAgent[]
}) {
  const [form, setForm] = useState({ ghost: '', host: '', transport: '', outcome: '', relay: '', port: '', since: '' })
  const [searchHost, setSearchHost] = useState('')
  const [mode, setMode] = useState<'connections' | 'targets'>('connections')
  const [focusedTarget, setFocusedTarget] = useState<GhostTrafficTarget>()
  const [targetPage, setTargetPage] = useState(0)
  const [cursors, setCursors] = useState<string[]>([])
  const [selected, setSelected] = useState<number>()
  const [policyOpen, setPolicyOpen] = useState(false)
  useEffect(() => {
    const timer = window.setTimeout(() => setSearchHost(form.host.trim()), 250)
    return () => window.clearTimeout(timer)
  }, [form.host])
  const update = (key: keyof typeof form, value: string) => {
    setForm((prev) => ({ ...prev, [key]: value }))
    setCursors([])
    setTargetPage(0)
  }
  const filters = {
    agent_id: Number(form.ghost) || undefined,
    host: searchHost || undefined,
    transport: form.transport || undefined,
    outcome: form.outcome || undefined,
    relay_state: (form.relay || undefined) as TrafficRelayState | undefined,
    port: form.port === '' ? undefined : Number(form.port),
    since: asISO(form.since), limit: PAGE,
  }
  const activeProject = focusedTarget?.project_code ?? project
  const connectionsFilter = { ...filters, cursor: cursors.at(-1), target: focusedTarget?.target }
  const q = useQuery({
    queryKey: ['ghost-traffic', activeProject, connectionsFilter],
    queryFn: () => api.ghostTraffic(activeProject, connectionsFilter),
    enabled: mode === 'connections',
    refetchInterval: cursors.length === 0 ? 15_000 : false,
  })
  const targets = useQuery({
    queryKey: ['ghost-traffic-targets', project, filters, targetPage],
    queryFn: () => api.ghostTrafficTargets(project, { ...filters, offset: targetPage * PAGE }),
    enabled: mode === 'targets',
  })
  const detail = useQuery({
    queryKey: ['ghost-traffic-detail', activeProject, selected],
    queryFn: () => api.ghostTrafficConnection(selected!, activeProject),
    enabled: selected !== undefined,
    refetchInterval: 15_000,
  })
  const row = detail.data
  const current = mode === 'targets' ? targets : q
  const page = mode === 'targets' ? targetPage : cursors.length
  const changeMode = (next: typeof mode) => {
    setMode(next)
    setFocusedTarget(undefined)
    setCursors([])
  }
  return (
    <Box sx={{ flex: 1, minHeight: 0, minWidth: 0, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 1.5 }}>
      <Stack direction="row" useFlexGap spacing={1} sx={{ flexWrap: 'wrap', alignItems: 'center' }}>
        <Box sx={{ flex: '1 1 340px' }}>
          <Typography variant="subtitle1" component="h2" sx={{ fontWeight: 600 }}>Proxy connections</Typography>
          <Typography variant="body2" color="text.secondary">
            Connection metadata only. Direct Ghost traffic and HTTPS contents aren’t recorded here.
          </Typography>
        </Box>
        {project && <Button size="small" variant="outlined" onClick={() => setPolicyOpen(true)}>Proxy controls</Button>}
      </Stack>
      <Stack direction="row" useFlexGap spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <ToggleButtonGroup size="small" exclusive value={mode} aria-label="Traffic view"
          onChange={(_, next: typeof mode | null) => { if (next) changeMode(next) }}>
          <ToggleButton value="connections" sx={{ textTransform: 'none' }}>Connections</ToggleButton>
          <ToggleButton value="targets" sx={{ textTransform: 'none' }}>By target</ToggleButton>
        </ToggleButtonGroup>
        {focusedTarget && <>
          <Chip label={`${focusedTarget.target} · ${focusedTarget.project_code}`}
            sx={{ maxWidth: '100%', height: 'auto', '& .MuiChip-label': { whiteSpace: 'normal', overflowWrap: 'anywhere' } }} />
          <Button size="small" onClick={() => changeMode('targets')}>Back to targets</Button>
        </>}
        {mode === 'targets' && <Typography variant="body2" color="text.secondary">
          Grouped by requested host or IP, across all matching ports.
        </Typography>}
      </Stack>
      <Stack direction="row" useFlexGap spacing={1} sx={{ flexWrap: 'wrap', rowGap: 1.5, '& > *': { minWidth: 0 } }}>
        {project && agents.length > 0 ? (
          <TextField select size="small" label="Ghost" value={form.ghost} sx={{ flex: '1 1 150px' }}
            onChange={(e) => update('ghost', e.target.value)}>
            <MenuItem value="">All Ghosts</MenuItem>
            {agents.map((a) => <MenuItem key={a.id} value={String(a.id)}>{a.name} (#{a.id})</MenuItem>)}
          </TextField>
        ) : (
          <TextField size="small" label="Ghost ID" value={form.ghost} sx={{ flex: '1 1 100px' }}
            onChange={(e) => { if (/^\d*$/.test(e.target.value)) update('ghost', e.target.value) }} />
        )}
        <TextField size="small" label="Target or TLS SNI" value={form.host} sx={{ flex: '2 1 170px' }}
          slotProps={{ htmlInput: { maxLength: 253 } }} onChange={(e) => update('host', e.target.value)} />
        <TextField size="small" label="Port" value={form.port} sx={{ flex: '1 1 78px' }}
          onChange={(e) => { const v = e.target.value; if (/^\d{0,5}$/.test(v) && Number(v) <= 65535) update('port', v) }} />
        <TextField select size="small" label="Traffic type" value={form.transport}
          sx={{ flex: '1 1 145px' }} onChange={(e) => update('transport', e.target.value)}>
          <MenuItem value="">All types</MenuItem>
          {Object.entries(TRANSPORT).map(([k, label]) => <MenuItem key={k} value={k}>{label}</MenuItem>)}
        </TextField>
        <TextField select size="small" label="Decision" value={form.outcome}
          sx={{ flex: '1 1 175px' }} onChange={(e) => update('outcome', e.target.value)}>
          <MenuItem value="">Any decision</MenuItem>
          {OUTCOMES.map((o) => <MenuItem key={o} value={o}>{decisionLabel(o)}</MenuItem>)}
        </TextField>
        <TextField select size="small" label="Relay state" value={form.relay}
          sx={{ flex: '1 1 180px' }} onChange={(e) => update('relay', e.target.value)}>
          <MenuItem value="">Any relay state</MenuItem>
          {Object.entries(relayLabels).map(([value, label]) => <MenuItem key={value} value={value}>{label}</MenuItem>)}
        </TextField>
        <TextField size="small" type="datetime-local" label="Since (local time)" value={form.since}
          sx={{ flex: '1 1 235px' }} slotProps={{ inputLabel: { shrink: true } }} onChange={(e) => update('since', e.target.value)} />
      </Stack>
      {current.error && <Alert severity="error">{current.error.message}</Alert>}
      {mode === 'targets' ? <TargetTable rows={targets.data?.rows ?? []} showProject={!project}
        state={targets.isLoading ? 'Loading targets…' : targets.error ? 'Could not load targets.' : 'No targets match these filters.'}
        open={(selectedTarget) => { setFocusedTarget(selectedTarget); setCursors([]); setMode('connections') }} /> :
      <TrafficTable rows={q.data?.rows ?? []} showProject={!project} inspect={setSelected}
        state={q.isLoading ? 'Loading proxy connections…' : q.error ? 'Could not load proxy connections.'
          : cursors.length ? 'No connections on this page. Go back to live traffic.'
          : Object.values(form).some(Boolean) ? 'No connections match these filters.'
          : 'No proxy connections recorded yet.'} />}
      <Stack direction="row" useFlexGap spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        {current.data && <Typography variant="body2" color="text.secondary" sx={{ mr: 'auto' }}>
          {current.data.total.toLocaleString()} {mode === 'targets' ? 'target' : 'connection'}
          {current.data.total !== 1 && 's'} · Page {1 + page}
          {mode === 'connections' && !page && ' · Refreshes every 15s'}
        </Typography>}
        <Button disabled={!page} onClick={() => mode === 'targets'
          ? setTargetPage((prev) => prev - 1) : setCursors((prev) => prev.slice(0, -1))}>Previous</Button>
        <Button disabled={searchHost !== form.host.trim() || (mode === 'targets'
          ? (targetPage + 1) * PAGE >= (targets.data?.total ?? 0) : !q.data?.next_cursor)} onClick={() => {
          if (mode === 'targets') { setTargetPage((prev) => prev + 1); return }
          const next = q.data?.next_cursor
          if (next) setCursors((prev) => [...prev, next])
        }}>Next</Button>
        {mode === 'connections' && !!cursors.length && <Button onClick={() => setCursors([])}>Back to live</Button>}
      </Stack>
      <Dialog open={selected !== undefined} onClose={() => setSelected(undefined)} fullWidth>
        <DialogTitle>Connection #{selected}</DialogTitle>
        <DialogContent dividers>
          {detail.error && <Alert severity="error">{detail.error.message}</Alert>}
          {!detail.error && !row && <Typography>Loading connection…</Typography>}
          {row && <Box component="dl" sx={{ m: 0, display: 'grid', gridTemplateColumns: 'minmax(0, 35%) minmax(0, 1fr)', gap: 1,
                                            '& dd': { m: 0, overflowWrap: 'anywhere' } }}>
            {Object.entries({
              Destination: destination(row), Type: transportLabel(row), Decision: <Decision value={row.outcome} />,
              Relay: relayLabels[row.relay_state],
              Reason: row.reason, Project: row.project_code, Ghost: row.agent_name && `${row.agent_name} (#${row.agent_id})`,
              Grant: row.grant_username, 'Grant note': row.grant_note,
              Started: when(row.at), Ended: row.closed_at && when(row.closed_at),
              'Duration (ms)': row.duration_ms, 'Bytes up': row.bytes_up, 'Bytes down': row.bytes_down,
              'TLS SNI': row.tls_sni, 'SNI differs from target': row.sni_mismatch ? 'Yes' : 'Not observed',
            }).map(([label, value]) => <Box key={label} sx={{ display: 'contents' }}>
              <Typography component="dt" variant="body2" color="text.secondary">{label}</Typography>
              <Typography component="dd" variant="body2">{value ?? '—'}</Typography>
            </Box>)}
          </Box>}
        </DialogContent>
        <DialogActions>
          {row?.agent_id && <Button onClick={() => {
            update('ghost', String(row.agent_id)); setSelected(undefined)
          }}>Filter to this Ghost</Button>}
          <Button onClick={() => setSelected(undefined)}>Close</Button>
        </DialogActions>
      </Dialog>
      {project && policyOpen && <PolicyDialog project={project} close={() => setPolicyOpen(false)} />}
    </Box>
  )
}

function PolicyDialog({ project, close }: { project: string; close: () => void }) {
  const q = useQuery({ queryKey: ['ghost-traffic-policy', project], queryFn: () => api.ghostTrafficPolicy(project),
    refetchOnMount: 'always', refetchOnWindowFocus: false, refetchOnReconnect: false })
  return <Dialog open onClose={close} fullWidth maxWidth="md">
    <DialogTitle>Proxy controls · {project}</DialogTitle>
    {q.data && !q.isFetching ? <PolicyEditor project={project} policy={q.data} close={close} /> : <>
      <DialogContent>{q.error ? <Alert severity="error">{q.error.message}</Alert> : 'Loading controls…'}</DialogContent>
      <DialogActions><Button onClick={close}>Close</Button></DialogActions>
    </>}
  </Dialog>
}

const rate = (text: string) => text.trim() === '' ? null : Number(text)
const validRate = (s: string) => s.trim() === '' || (/^\d+$/.test(s) && Number(s) >= 1 && Number(s) <= 1_000_000)

function PolicyEditor({ project, policy, close }: {
  project: string; policy: GhostTrafficPolicy & { revision: number }; close: () => void
}) {
  const qc = useQueryClient()
  const [blocked, setBlocked] = useState(policy.blocked)
  const [cap, setCap] = useState(String(policy.connections_per_minute ?? ''))
  const [assets, setAssets] = useState(Object.entries(policy.assets).map(([host, entry]) => ({
    host, blocked: entry.blocked, cap: String(entry.connections_per_minute ?? ''),
  })))
  const mutation = useMutation({
    mutationFn: () => api.setGhostTrafficPolicy(project, policy.revision, {
      blocked, connections_per_minute: rate(cap), assets: Object.fromEntries(assets.map((a) => [
        a.host.trim(), { blocked: a.blocked, connections_per_minute: rate(a.cap) },
      ])),
    }),
    onSuccess: (saved) => { qc.setQueryData(['ghost-traffic-policy', project], saved); close() },
  })
  const valid = validRate(cap) && assets.every((a) => a.host.trim() && validRate(a.cap))
    && new Set(assets.map((a) => a.host.trim())).size === assets.length
  const patchAsset = (i: number, patch: Partial<typeof assets[number]>) =>
    setAssets((prev) => prev.map((a, idx) => idx === i ? { ...a, ...patch } : a))
  return <>
    <DialogContent dividers>
      <Stack spacing={2}>
        <Alert severity="warning" variant="outlined">
          These controls only restrict new proxy connections. They never override project scope or
          close existing streams. Limits count admissions over a rolling minute across all Ghosts
          in this project. An asset matches the exact requested host or IP, not aliases or TLS SNI.
        </Alert>
        {mutation.error && <Alert severity="error">{mutation.error.message}</Alert>}
        <Stack direction="row" useFlexGap spacing={2} sx={{ flexWrap: 'wrap' }}>
          <FormControlLabel label="Block all new project proxy connections" control={
            <Checkbox checked={blocked} onChange={(e) => setBlocked(e.target.checked)} />} />
          <TextField size="small" label="Project connections/min" placeholder="Unlimited" value={cap}
            error={!validRate(cap)} onChange={(e) => setCap(e.target.value)} />
        </Stack>
        <Typography variant="subtitle2">Per-asset controls</Typography>
        {assets.map((a, i) => <Stack key={i} direction="row" useFlexGap spacing={1} sx={{ flexWrap: 'wrap' }}>
          <TextField size="small" label="Host or IP" value={a.host} onChange={(e) => patchAsset(i, { host: e.target.value })} />
          <TextField size="small" label="Asset connections/min" placeholder="Unlimited" value={a.cap}
            error={!validRate(a.cap)} onChange={(e) => patchAsset(i, { cap: e.target.value })} />
          <FormControlLabel label="Block" control={
            <Checkbox checked={a.blocked} onChange={(e) => patchAsset(i, { blocked: e.target.checked })} />} />
          <Button onClick={() => setAssets((prev) => prev.filter((_, idx) => idx !== i))}>Remove</Button>
        </Stack>)}
        <Button sx={{ alignSelf: 'start' }} disabled={assets.length >= 500}
          onClick={() => setAssets((prev) => [...prev, { host: '', blocked: false, cap: '' }])}>Add asset</Button>
      </Stack>
    </DialogContent>
    <DialogActions>
      <Button onClick={close} disabled={mutation.isPending}>Cancel</Button>
      <Button variant="contained" disabled={!valid || mutation.isPending} onClick={() => mutation.mutate()}>Save controls</Button>
    </DialogActions>
  </>
}
