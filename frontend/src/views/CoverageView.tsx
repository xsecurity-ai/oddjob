import { useMemo } from 'react'
import { Alert, Box, Stack, Tooltip, Typography, alpha } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import type { ColumnDef } from '../lib/columns'
import { explorationApi, type CoverageRow } from '../lib/exploration'
import { neon } from '../theme'

/** The three-state coverage cell, rendered exactly like the Findings
 *  column in WebAssetsPanel: "looked at and clean" and "nothing has
 *  touched this" are different answers, and collapsing the second into
 *  the first is how a dark host gets mistaken for a safe one. */
function CoverageCell({ row }: { row: CoverageRow }) {
  if (row.state === 'findings') {
    return (
      <Tooltip title="Findings are anchored here.">
        <Box sx={{ color: neon.text }}>{row.findings}</Box>
      </Tooltip>
    )
  }
  if (row.state === 'untouched') {
    return (
      <Tooltip title="Nothing has been tried here and no scan has reached it.
                      This is not a clean result.">
        <Box sx={{ color: alpha(neon.muted, 0.3) }}>—</Box>
      </Tooltip>
    )
  }
  if (row.state === 'unscanned') {
    return (
      <Tooltip title="Attempted but not concluded: only inconclusive attempts,
                      or ports scanned without a finding sweep.">
        <Box sx={{ color: alpha(neon.yellow, 0.75), fontSize: 10.5 }}>unscanned</Box>
      </Tooltip>
    )
  }
  return (
    <Tooltip title="Looked at -- at least one conclusive attempt or a finding
                    sweep -- and nothing found.">
      <Box sx={{ color: alpha(neon.green, 0.75) }}>0</Box>
    </Tooltip>
  )
}

const columns: ColumnDef<CoverageRow>[] = [
  { field: 'host', headerName: 'Host', flex: 1, minWidth: 220 },
  { field: 'state', headerName: 'Coverage', width: 130,
    renderCell: (p) => <CoverageCell row={p.row as CoverageRow} /> },
  { field: 'facts', headerName: 'Facts', width: 100, type: 'number' },
  { field: 'intents', headerName: 'Intents', width: 100, type: 'number' },
  { field: 'findings', headerName: 'Findings', width: 110, type: 'number' },
  { field: 'last_fact_at', headerName: 'Last attempt', width: 200,
    renderCell: (p) => {
      const v = (p.row as CoverageRow).last_fact_at
      return v ? new Date(v).toLocaleString() : '—'
    } },
]

export function CoverageView({ project }: { project: string | null }) {
  const query = useQuery({
    queryKey: ['exploration-coverage', project],
    queryFn: () => explorationApi.coverage(project as string),
    enabled: !!project,
  })
  const rows = useMemo(() => query.data?.rows ?? [], [query.data])

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {!project ? (
        <Alert severity="info">
          Coverage is computed over one engagement's scope. Choose a project
          to see which of its in-scope hosts have been looked at.
        </Alert>
      ) : (
        <>
          {query.data && (
            <Stack direction="row" spacing={2} sx={{ px: 0.5, py: 1, flexShrink: 0 }}>
              <Typography sx={{ fontSize: 12, color: neon.muted }}>
                In scope: <b style={{ color: neon.text }}>{query.data.total_in_scope}</b>
              </Typography>
              <Typography sx={{ fontSize: 12, color: neon.muted }}>
                Touched: <b style={{ color: neon.green }}>{query.data.tested}</b>
              </Typography>
              <Typography sx={{ fontSize: 12, color: neon.muted }}>
                Untested: <b style={{ color: neon.yellow }}>{query.data.untested}</b>
              </Typography>
            </Stack>
          )}
          <DataTable rows={rows} columns={columns as ColumnDef[]}
            loading={query.isLoading} error={query.error}
            tableId="exploration-coverage" getRowId={(r: CoverageRow) => r.host}
            initialSort={{ field: 'host', sort: 'asc' }} />
        </>
      )}
    </Box>
  )
}
