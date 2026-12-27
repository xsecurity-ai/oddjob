import { allPages } from '../lib/tableExport'
import { useDeferredValue, useMemo, useState } from 'react'
import {
  Alert, Box, Chip, FormControlLabel, MenuItem, Stack, Switch, TextField,
  ToggleButton, ToggleButtonGroup, Tooltip, Typography, alpha,
} from '@mui/material'
import WarningAmberIcon from '@mui/icons-material/WarningAmber'
import LockIcon from '@mui/icons-material/LockOutlined'
import { useQuery } from '@tanstack/react-query'
import { api, type GhostAgent, type ProxyConnection } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import { humanBytes } from '../lib/evidence'
import { DataTable } from './DataTable'
import { neon, themed } from '../theme'

/**
 * What went through the ghost proxy, and what it refused.
 *
 * Every CONNECT -- SOCKS or HTTPS-proxy -- leaves a row, allowed or
 * not. For an HTTPS destination that row is ALL there is: the stream
 * is TLS between the browser and the target and Oddjob has no key for
 * it, so the time, the bytes and the TLS server name (sent in the
 * clear) are the visibility there is. Plain HTTP is captured in full
 * and lands in the Web view instead. The server's own sentence about
 * that (`note`) is shown above the table rather than paraphrased.
 */

const OUTCOME_COLOR: Record<string, string> = themed(() => ({
  allowed: neon.green,
  refused_scope: neon.yellow,
  refused_agent: neon.yellow,
  refused_auth: neon.red,
  refused_command: neon.red,
}))

export const OUTCOMES = ['allowed', 'refused_scope', 'refused_auth',
                         'refused_agent', 'refused_command', 'refused_policy', 'refused_rate']

/** "340 ms", "12.4 s", "3m 07s", "1h 04m". */
function duration(ms: number | null): string {
  if (ms == null) return ''
  if (ms < 1000) return `${ms} ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`
  const s = Math.floor(ms / 1000)
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (h) return `${h}h ${String(m).padStart(2, '0')}m`
  return `${m}m ${String(s % 60).padStart(2, '0')}s`
}

function when(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

export function ProxyConnectionsPanel({ project, agent }: {
  project: string
  agent: GhostAgent
}) {
  const { me } = useAuth()
  const siteAdmin = !!me?.user.is_site_admin
  const [which, setWhich] = useState<'ghost' | 'all'>('ghost')
  const [outcome, setOutcome] = useState('')
  const [typed, setTyped] = useState('')
  const host = useDeferredValue(typed.trim())
  // Failed credentials have no project. Site-wide, so site admin only,
  // and the server enforces that whatever this switch says.
  const [unscoped, setUnscoped] = useState(false)

  const q = useQuery({
    queryKey: ['proxy-connections', project, which, agent.id, outcome, host, unscoped],
    queryFn: () => unscoped
      ? api.proxyConnectionsUnscoped({ outcome: outcome || undefined,
                                       host: host || undefined, limit: 500 })
      : api.proxyConnections(project, {
          agent_id: which === 'ghost' ? agent.id : undefined,
          outcome: outcome || undefined, host: host || undefined, limit: 500 }),
    refetchInterval: 15_000,
  })

  const rows = q.data?.rows ?? []

  const columns = useMemo<ColumnDef<ProxyConnection>[]>(() => [
    { field: 'at', headerName: 'Time', width: 170,
      renderCell: (p) => (
        <Box component="span" sx={{ fontSize: 11.5 }}>{when(p.row.at)}</Box>
      ) },
    { field: 'agent_name', headerName: 'Ghost', width: 120,
      valueGetter: (v) => v ?? '' },
    { field: 'grant_username', headerName: 'Grant', width: 170,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => p.row.grant_username
        ? (
          <Tooltip title={p.row.grant_note || 'no note'}>
            <Box component="code" sx={{ fontSize: 11 }}>
              {p.row.grant_username}
            </Box>
          </Tooltip>
        ) : null },
    { field: 'host', headerName: 'Destination', flex: 1, minWidth: 180,
      valueGetter: (_v, row) => `${row.host}:${row.port}`,
      renderCell: (p) => (
        <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center' }}>
          {p.row.encrypted && (
            <Tooltip title="Encrypted: contents not captured, metadata only">
              <LockIcon sx={{ fontSize: 13, color: neon.muted }} />
            </Tooltip>
          )}
          <Box component="span" sx={{ fontFamily: 'ui-monospace, Menlo, monospace',
                                      fontSize: 11.5 }}>
            {p.row.host}:{p.row.port}
          </Box>
        </Stack>
      ) },
    { field: 'tls_sni', headerName: 'SNI', flex: 0.8, minWidth: 150,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => p.row.tls_sni ? (
        <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center' }}>
          {p.row.sni_mismatch && (
            <Tooltip title={`The TLS hello named ${p.row.tls_sni}, not `
              + `${p.row.host}. The scope gate ruled on ${p.row.host}.`}>
              <WarningAmberIcon sx={{ fontSize: 14, color: neon.yellow }} />
            </Tooltip>
          )}
          <Box component="span" sx={{ fontFamily: 'ui-monospace, Menlo, monospace',
            fontSize: 11.5, color: p.row.sni_mismatch ? neon.yellow : neon.text }}>
            {p.row.tls_sni}
          </Box>
        </Stack>
      ) : null },
    { field: 'outcome', headerName: 'Outcome', width: 130,
      type: 'singleSelect', valueOptions: OUTCOMES,
      renderCell: (p) => {
        const c = OUTCOME_COLOR[p.row.outcome] ?? neon.muted
        return (
          <Chip size="small" variant="outlined" label={p.row.outcome}
            sx={{ height: 19, fontSize: 10.5, color: c,
                  borderColor: alpha(c, 0.5) }} />
        )
      } },
    { field: 'reason', headerName: 'Reason', flex: 1, minWidth: 160,
      valueGetter: (v) => v ?? '',
      renderCell: (p) => p.row.reason ? (
        <Tooltip title={p.row.reason}>
          <Box component="span" sx={{ fontSize: 11.5, color: neon.muted }}>
            {p.row.reason}
          </Box>
        </Tooltip>
      ) : null },
    { field: 'bytes_up', headerName: 'Up', width: 80, type: 'number',
      renderCell: (p) => humanBytes(p.row.bytes_up) },
    { field: 'bytes_down', headerName: 'Down', width: 80, type: 'number',
      renderCell: (p) => humanBytes(p.row.bytes_down) },
    { field: 'duration_ms', headerName: 'Duration', width: 90, type: 'number',
      renderCell: (p) => p.row.duration_ms == null
        ? (p.row.outcome === 'allowed' && !p.row.closed_at
          ? <Box component="span" sx={{ color: neon.cyan, fontSize: 11 }}>open</Box>
          : '')
        : duration(p.row.duration_ms) },
  ], [])

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', height: '62vh', gap: 1 }}>
      {q.data?.note && (
        <Alert severity="info" variant="outlined" sx={{ fontSize: 11.5, py: 0 }}>
          {q.data.note}
        </Alert>
      )}

      <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <ToggleButtonGroup size="small" exclusive value={which}
          disabled={unscoped}
          onChange={(_e, v) => { if (v) setWhich(v) }}>
          <ToggleButton value="ghost" sx={{ fontSize: 10.5, py: 0.3 }}>
            {agent.name}
          </ToggleButton>
          <ToggleButton value="all" sx={{ fontSize: 10.5, py: 0.3 }}>
            All ghosts
          </ToggleButton>
        </ToggleButtonGroup>
        <TextField select size="small" label="Outcome" value={outcome}
          onChange={(e) => setOutcome(e.target.value)}
          sx={{ minWidth: 150, '& .MuiInputBase-input': { fontSize: 12 } }}>
          <MenuItem value="">any</MenuItem>
          {OUTCOMES.map((o) => <MenuItem key={o} value={o}>{o}</MenuItem>)}
        </TextField>
        <TextField size="small" label="Host or SNI contains" value={typed}
          onChange={(e) => setTyped(e.target.value)}
          sx={{ minWidth: 200, '& .MuiInputBase-input': { fontSize: 12 } }} />
        {siteAdmin && (
          <Tooltip title="Attempts with a credential that resolved to nothing, and
            commands refused before any credential was read. They belong to
            no project, so only a site admin sees them.">
            <FormControlLabel
              control={<Switch size="small" checked={unscoped}
                                onChange={(e) => setUnscoped(e.target.checked)} />}
              label={<Typography sx={{ fontSize: 11.5 }}>
                Unscoped attempts (site-wide)
              </Typography>} />
          </Tooltip>
        )}
        <Box sx={{ flexGrow: 1 }} />
        <Typography sx={{ fontSize: 11, color: neon.muted }}>
          {q.data ? (q.data.total > rows.length
            ? `newest ${rows.length} of ${q.data.total}`
            : `${q.data.total} connection${q.data.total === 1 ? '' : 's'}`) : ''}
        </Typography>
      </Stack>

      <DataTable
        tableId="proxy-connections"
        siteWideExport={unscoped}
        exportAll={() => allPages(async (limit, offset) => {
          const filters = { outcome: outcome || undefined, host: host || undefined, limit, offset }
          const page = unscoped ? await api.proxyConnectionsUnscoped(filters)
            : await api.proxyConnections(project, {
              agent_id: which === 'ghost' ? agent.id : undefined, ...filters })
          return { items: page.rows }
        })}
        rows={rows}
        columns={columns as ColumnDef[]}
        loading={q.isLoading}
        error={q.error as Error | null}
        initialSort={{ field: 'at', sort: 'desc' }}
        note="Plain-HTTP exchanges through the proxy are in the Web view (source: proxy)."
      />
    </Box>
  )
}
