import { useMemo, useState } from 'react'
import { Alert, Box, Button, Stack, Tooltip, Typography, alpha } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import type { ColumnDef } from '../lib/columns'
import { explorationApi, type CoverageRow } from '../lib/exploration'
import { push } from '../lib/route'
import { neon } from '../theme'

const dateLabel = (value: string | null) => value ? new Date(value).toLocaleString() : '—'
const count = (n: number, noun: string, plural = `${noun}s`) => `${n.toLocaleString()} ${n === 1 ? noun : plural}`

type Leader = { value: number; tied: boolean } | null

/** A rank compares observed counts; it says nothing about how much testing
 *  is enough. Suppress the label when all targets are tied or not all loaded. */
function leader(rows: CoverageRow[], field: 'attempts' | 'intel_files' | 'http_captures', truncated: boolean): Leader {
  if (truncated || rows.length < 2) return null
  const highest = rows.reduce((n, row) => Math.max(n, row[field]), 0)
  const tied = rows.filter(row => row[field] === highest).length
  return highest && tied < rows.length ? { value: highest, tied: tied > 1 } : null
}

function Activity({ value, top, label, empty }: {
  value: number; top: Leader; label: string; empty: string
}) {
  if (!value) return <Box sx={{ color: neon.muted }}>{empty}</Box>
  return <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, width: '100%', minWidth: 0 }}>
    <Box component="span" sx={{ whiteSpace: 'nowrap' }}>{count(value, label)}</Box>
    {top?.value === value && <Typography component="span" sx={{ color: neon.cyan, fontSize: 11, fontWeight: 700 }}>
      {top.tied ? 'Tied most' : 'Most'}
    </Typography>}
  </Box>
}

export function CoverageDetail({ row, project }: { row: CoverageRow; project: string }) {
  return <Stack spacing={0.75} sx={{ p: 1.5 }}>
    <Typography variant="body2"><b>Attempts</b> · {count(row.attempts, 'logbook entry', 'logbook entries')} · {row.techniques.join(', ') || 'no techniques recorded'}</Typography>
    <Typography variant="body2">Outcomes: {Object.entries(row.outcomes).filter(([, n]) => n > 0)
      .map(([outcome, n]) => `${outcome}: ${n}`).join(' · ') || 'none recorded'}</Typography>
    <Typography variant="body2"><b>Hands-on time</b> · {row.hands_on_minutes == null
      ? 'Unknown — no attempts report time'
      : `${count(row.hands_on_minutes, 'minute')} logged across ${row.timed_attempts.toLocaleString()} of ${count(row.attempts, 'attempt')}`}</Typography>
    <Typography variant="body2"><b>Scans</b> · {count(row.tcp_ports, 'TCP port')} · {count(row.udp_ports, 'UDP port')} · {row.sweep_scanners.join(', ') || 'no sweep tools recorded'}</Typography>
    <Typography variant="body2"><b>Surface</b> · {count(row.open_services, 'open service')} · {count(row.known_urls, 'known URL')} · {count(row.findings, 'finding')}</Typography>
    <Typography variant="body2"><b>Intel</b> · {count(row.intel_files, 'nonblank file')} in Target Intel. <b>Traffic</b> · {count(row.http_captures, 'stored HTTP capture')}.</Typography>
    <Typography variant="body2" color="text.secondary">Last logbook entry: {dateLabel(row.last_attempt_at)} · Last sweep: {dateLabel(row.last_sweep_at)} · Last port scan: {dateLabel(row.last_scan_at)}</Typography>
    <Typography variant="body2" color="text.secondary">Attempts, reported hands-on time and sweeps are project-specific. Hands-on time excludes unattended tool runtime; missing reports are unknown. Intel, services, URLs, captures and port history follow shared targets. Captures can be imported, partial or deduplicated; they do not measure all network traffic. Plans and findings alone do not establish testing.</Typography>
    <Stack direction="row" spacing={1}>
      <Button size="small" onClick={() => push({ view: 'targets', project, host: row.host })}>Open target</Button>
    </Stack>
  </Stack>
}

function SurfaceStat({ value, label, hint }: { value: number | string; label: string; hint: string }) {
  return <Tooltip title={hint}>
    <Box sx={{ px: 1.5, py: 0.75, borderLeft: `2px solid ${alpha(neon.muted, 0.35)}`, minWidth: 112 }}>
      <Typography sx={{ fontSize: 20, lineHeight: 1.2, color: neon.text, fontWeight: 700 }}>{value.toLocaleString()}</Typography>
      <Typography sx={{ fontSize: 12, color: neon.muted }}>{label}</Typography>
    </Box>
  </Tooltip>
}

export function CoverageView({ project }: { project: string | null }) {
  const query = useQuery({
    queryKey: ['exploration-coverage', project],
    queryFn: () => explorationApi.coverage(project as string),
    enabled: !!project,
  })
  const [expanded, setExpanded] = useState<string | null>(null)
  const rows = useMemo(() => query.data?.rows ?? [], [query.data])
  const columns = useMemo<ColumnDef<CoverageRow>[]>(() => {
    const truncated = query.data?.truncated ?? false
    const attempts = leader(rows, 'attempts', truncated)
    const intel = leader(rows, 'intel_files', truncated)
    const traffic = leader(rows, 'http_captures', truncated)
    return [
      { field: 'host', headerName: 'Target', flex: 1.4, minWidth: 185 },
      { field: 'attempts', headerName: 'Attempts', flex: 1, minWidth: 160, type: 'number', firstSort: 'desc',
        renderCell: ({ row: r }) => <Box>
          <Activity value={r.attempts} top={attempts} label="attempt" empty={r.last_test_at ? 'Scan only' : 'No test record'} />
          {!!r.outcomes.inconclusive && <Typography sx={{ color: neon.yellow, fontSize: 11 }}>
            {`${r.outcomes.inconclusive.toLocaleString()} inconclusive`}
          </Typography>}
        </Box> },
      { field: 'intel', headerName: 'Intel', flex: 1, minWidth: 125, type: 'number', firstSort: 'desc',
        valueGetter: (_v, r) => r.intel_files,
        renderCell: ({ row: r }) => <Activity value={r.intel_files} top={intel} label="file" empty="No notes" /> },
      { field: 'traffic', headerName: 'Traffic', flex: 1, minWidth: 145, type: 'number', firstSort: 'desc',
        valueGetter: (_v, r) => r.http_captures,
        renderCell: ({ row: r }) => <Activity value={r.http_captures} top={traffic} label="capture" empty="No captures" /> },
      { field: 'last_test_at', headerName: 'Last test', flex: 1, minWidth: 135, type: 'dateTime', firstSort: 'desc',
        sortComparator: (a, b) => a == null ? (b == null ? 0 : -1) : b == null ? 1 : Date.parse(a) - Date.parse(b),
        renderCell: ({ row: r }) => r.last_test_at ? <Tooltip title={dateLabel(r.last_test_at)}>
          <span>{new Date(r.last_test_at).toLocaleDateString()}</span></Tooltip> : '—' },
    ]
  }, [rows, query.data?.truncated])

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {!project ? <Alert severity="info">Choose a project to compare its in-scope targets.</Alert> : <>
        {query.data && <Box sx={{ px: 0.5, py: 1, flexShrink: 0 }}>
          <Typography variant="subtitle2" sx={{ mb: 0.75 }}>Attack surface</Typography>
          <Stack direction="row" spacing={2} useFlexGap sx={{ flexWrap: 'wrap' }}>
            <SurfaceStat value={`${query.data.tested.toLocaleString()} of ${query.data.total_in_scope.toLocaleString()} targets`}
              label="With test records" hint="Targets with a logbook attempt, scanner sweep or recorded port scan, out of all in-scope targets. This does not mean testing is complete." />
            <SurfaceStat value={query.data.open_services} label="Open services" hint="Recorded open port and protocol pairs across in-scope targets." />
            <SurfaceStat value={query.data.known_urls} label="Known URLs" hint="Distinct URLs per target, including links not yet visited." />
          </Stack>
        </Box>}
        <Typography variant="body2" sx={{ px: 0.5, py: 0.75, color: neon.muted }}>
          Attempts count logbook entries, including failed and inconclusive attempts. Last test is the latest recorded attempt or scan. Counts show recorded activity, not progress toward a testing goal. Click a heading to rank; click a target for details.
        </Typography>
        {query.data?.truncated && <Alert severity="warning">Showing the {rows.length} targets with the most logged attempts, out of {query.data.total_in_scope}. Intel and traffic rankings compare only these rows. Surface totals cover the whole project.</Alert>}
        <DataTable rows={rows} columns={columns as ColumnDef[]} loading={query.isLoading} error={query.error}
          tableId="coverage-overview"
          // A cut-off list is refused rather than exported as if it were all.
          exportAll={query.data?.truncated ? async () => {
            throw new Error('Too many targets to export completely: the server returns only part of them.')
          } : undefined} getRowId={(r: CoverageRow) => r.host}
          expanded={expanded} onExpand={setExpanded} onRowClick={(r: CoverageRow) => setExpanded(expanded === r.host ? null : r.host)}
          renderDetail={(r: CoverageRow) => <CoverageDetail row={r} project={project} />}
          initialSort={{ field: 'attempts', sort: 'desc' }} />
      </>}
    </Box>
  )
}
