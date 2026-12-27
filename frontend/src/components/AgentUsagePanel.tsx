import { allPages } from '../lib/tableExport'
import { useMemo, useState } from 'react'
import { Box, Chip, Stack, Tooltip, Typography, alpha } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { api, type LlmCall, type LlmUsageSummary } from '../lib/api'
import { DataTable } from './DataTable'
import { LlmCallModal } from './LlmCallModal'
import type { ColumnDef } from '../lib/columns'
import { neon, themed } from '../theme'

/**
 * The agent call-log and its totals (feat-08).
 *
 * One row per model call the in-product agent made -- the chat
 * assistant, the remediation and PoC workers, the Slack bot -- with the
 * tokens it spent, the model, and the timing. The header totals the
 * same spend a budget (feat-02) enforces its caps against, so an
 * operator can see where an engagement's tokens went.
 *
 * Its own chunk, loaded only when the Usage tab is opened: it pulls in
 * DataTable, and AgentPanel is in the first-load bundle.
 */

const MONO = `'Share Tech Mono', monospace`

function fmtInt(n: number | null | undefined): string {
  return (n ?? 0).toLocaleString('en-US')
}

function fmtWhen(iso: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime())
    ? String(iso)
    : d.toISOString().replace('T', ' ').slice(0, 19)
}

function fmtDuration(ms: number | null): string {
  if (ms == null) return '—'
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`
}

const KIND_COLOR: Record<string, string> = themed(() => ({
  chat: neon.cyan,
  remediation: neon.purple,
  poc: neon.orange,
  slack: neon.green,
}))

function num(field: string, header: string, width = 92): ColumnDef<LlmCall> {
  return {
    field, headerName: header, width, filterable: false,
    renderCell: (p) => (
      <Box sx={{ width: '100%', textAlign: 'right', fontFamily: MONO,
                 fontSize: 12, color: neon.text }}>
        {fmtInt(p.value as number)}
      </Box>
    ),
  }
}

export function AgentUsagePanel({ project }: { project: string | null }) {
  const usage = useQuery({
    queryKey: ['agent-usage', project],
    queryFn: () => api.agentUsage(project!),
    enabled: !!project,
  })
  const summary = useQuery({
    queryKey: ['agent-usage-summary', project],
    queryFn: () => api.agentUsageSummary(project!),
    enabled: !!project,
  })
  const rows = useMemo<LlmCall[]>(() => usage.data ?? [], [usage.data])
  // Held with its project, so switching engagement cannot ask one's call of another.
  const [open, setOpen] = useState<{ project: string; call: LlmCall } | null>(null)

  const columns = useMemo<ColumnDef<LlmCall>[]>(() => [
    {
      field: 'created_at', headerName: 'When (UTC)', width: 168,
      filterable: false,
      renderCell: (p) => (
        <Box sx={{ fontFamily: MONO, fontSize: 12, color: neon.text }}>
          {fmtWhen(p.value as string)}
        </Box>
      ),
    },
    {
      field: 'kind', headerName: 'Task', width: 118,
      renderCell: (p) => {
        const k = String(p.value ?? '')
        const c = KIND_COLOR[k] ?? neon.muted
        return <Chip size="small" label={k || '—'} sx={{
          height: 19, fontSize: 10.5, color: c, bgcolor: alpha(c, 0.13) }} />
      },
    },
    {
      field: 'label', headerName: 'Subject', flex: 1, minWidth: 110,
      sortable: false,
      renderCell: (p) => (
        <Box sx={{ fontFamily: MONO, fontSize: 12,
                   color: p.value ? neon.text : alpha(neon.muted, 0.5),
                   overflow: 'hidden', textOverflow: 'ellipsis',
                   whiteSpace: 'nowrap' }}>
          {(p.value as string) || '—'}
        </Box>
      ),
    },
    {
      field: 'model', headerName: 'Model', flex: 1, minWidth: 150,
      renderCell: (p) => (
        <Box sx={{ fontFamily: MONO, fontSize: 12, color: neon.pink,
                   overflow: 'hidden', textOverflow: 'ellipsis',
                   whiteSpace: 'nowrap' }}>{p.value as string}</Box>
      ),
    },
    { field: 'connection', headerName: 'Connection', width: 140 },
    num('prompt_tokens', 'Prompt'),
    num('completion_tokens', 'Completion', 104),
    {
      field: 'cache_read_tokens', headerName: 'Cache r/w', width: 110,
      filterable: false, sortable: false,
      renderCell: (p) => (
        <Tooltip title="Cache read / cache write tokens, where the provider reports them">
          <Box sx={{ width: '100%', textAlign: 'right', fontFamily: MONO,
                     fontSize: 12, color: alpha(neon.muted, 0.95) }}>
            {fmtInt(p.row.cache_read_tokens)} / {fmtInt(p.row.cache_write_tokens)}
          </Box>
        </Tooltip>
      ),
    },
    {
      field: 'total_tokens', headerName: 'Total', width: 96, filterable: false,
      renderCell: (p) => (
        <Box sx={{ width: '100%', textAlign: 'right', fontFamily: MONO,
                   fontSize: 12, fontWeight: 600, color: neon.text }}>
          {fmtInt(p.value as number)}
        </Box>
      ),
    },
    num('turns', 'Turns', 74),
    {
      field: 'duration_ms', headerName: 'Time', width: 86, filterable: false,
      renderCell: (p) => (
        <Box sx={{ width: '100%', textAlign: 'right', fontFamily: MONO,
                   fontSize: 12, color: alpha(neon.muted, 0.95) }}>
          {fmtDuration(p.value as number | null)}
        </Box>
      ),
    },
    {
      field: 'stop_reason', headerName: 'Stop', width: 104, sortable: false,
      renderCell: (p) => (
        <Box sx={{ fontSize: 11.5, color: alpha(neon.muted, 0.95),
                   overflow: 'hidden', textOverflow: 'ellipsis',
                   whiteSpace: 'nowrap' }}>{(p.value as string) || '—'}</Box>
      ),
    },
  ], [])

  if (!project) {
    return (
      <Typography sx={{ p: 3, color: neon.muted }}>
        Pick an engagement to see its agent usage.
      </Typography>
    )
  }

  return (
    <Stack sx={{ flex: 1, minHeight: 0 }}>
      <UsageTotals s={summary.data} />
      <DataTable
        tableId="agent-usage"
        exportAll={() => allPages(async (limit, offset) => ({
          items: await api.agentUsage(project!, { limit, offset }) }))}
        rows={rows}
        columns={columns as ColumnDef[]}
        loading={usage.isLoading}
        error={usage.error as Error | null}
        initialSort={{ field: 'created_at', sort: 'desc' }}
        onRowClick={(call: LlmCall) => setOpen({ project, call })}
        activeRowId={open ? String(open.call.id) : null}
        project={project}
        note="Every LLM call this engagement's agent made, newest first. Tokens are normalised across providers; a call can take several model turns. Click a row for its input and output."
      />
      {open && open.project === project && (
        <LlmCallModal project={open.project} call={open.call} onClose={() => setOpen(null)} />
      )}
    </Stack>
  )
}

/** The spend, totalled -- the same numbers a budget reads. */
function UsageTotals({ s }: { s: LlmUsageSummary | undefined }) {
  const t = s?.total
  const stat = (label: string, value: string, color = neon.text) => (
    <Stack spacing={0.1} sx={{ minWidth: 72 }}>
      <Typography sx={{ fontSize: 10, color: neon.muted, letterSpacing: 0.4,
                        textTransform: 'uppercase' }}>{label}</Typography>
      <Typography sx={{ fontFamily: MONO, fontSize: 15, fontWeight: 600, color }}>
        {value}
      </Typography>
    </Stack>
  )
  return (
    <Stack direction="row" spacing={2.4} useFlexGap sx={{
      flexWrap: 'wrap', alignItems: 'center', px: 1.5, py: 1,
      borderBottom: `1px solid ${alpha(neon.purple, 0.18)}` }}>
      {stat('Calls', fmtInt(t?.calls))}
      {stat('Turns', fmtInt(t?.turns))}
      {stat('Prompt', fmtInt(t?.prompt_tokens))}
      {stat('Completion', fmtInt(t?.completion_tokens))}
      {stat('Cache read', fmtInt(t?.cache_read_tokens))}
      {stat('Total tokens', fmtInt(t?.total_tokens), neon.cyan)}
      <Stack direction="row" spacing={0.8} useFlexGap sx={{ flexWrap: 'wrap' }}>
        {(s?.by_kind ?? []).map((b) => {
          const c = KIND_COLOR[b.kind] ?? neon.muted
          return (
            <Tooltip key={b.kind}
                     title={`${b.calls} ${b.kind} call(s), ${fmtInt(b.total_tokens)} tokens`}>
              <Chip size="small"
                    label={`${b.kind} ${fmtInt(b.total_tokens)}`}
                    sx={{ height: 20, fontSize: 10.5, color: c,
                          bgcolor: alpha(c, 0.13) }} />
            </Tooltip>
          )
        })}
      </Stack>
    </Stack>
  )
}
