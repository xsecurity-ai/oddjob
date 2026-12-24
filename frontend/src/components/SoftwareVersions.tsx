import { useState } from 'react'
import { Alert, Box, Button, Link, TextField, Typography } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from './DataTable'
import type { ColumnDef } from '../lib/columns'
import { softwareApi, type SoftwareDeploymentRow, type SoftwareVersionRow } from '../lib/software'

const STEP = 100

/** The pages behind one product-and-version row, fetched when it is opened. */
function Pages({ row, onOpen }: { row: SoftwareVersionRow; onOpen: (page: SoftwareDeploymentRow) => void }) {
  const [search, setSearch] = useState('')
  const [limit, setLimit] = useState(STEP)
  const query = useQuery({
    queryKey: ['software-version-pages', row.software_id, row.version, search, limit],
    queryFn: () => softwareApi.versionPages(row.software_id, row.version, search, limit),
    placeholderData: previous => previous,
  })
  const shown = query.data?.items ?? []
  const total = query.data?.total ?? 0
  return (
    <Box sx={{ px: 2, py: 1.5 }}>
      <Box sx={{ display: 'flex', gap: 2, alignItems: 'center', mb: 1 }}>
        <TextField size="small" placeholder="Filter pages" value={search} sx={{ width: 320 }}
          onChange={e => { setSearch(e.target.value); setLimit(STEP) }} />
        <Typography variant="caption" color="text.secondary">
          {query.isLoading ? 'Loading…' : `${shown.length} of ${total} page(s)`}
        </Typography>
      </Box>
      {query.error && <Alert severity="error">{query.error.message}</Alert>}
      <Box sx={{ maxHeight: 320, overflow: 'auto' }}>
        {shown.map(page => (
          <Box key={page.id} sx={{ fontSize: 12.5, py: 0.25 }}>
            <Link component="button" underline="hover" onClick={() => onOpen(page)}
              title="Open this deployment's research Intel"
              sx={{ textAlign: 'left', wordBreak: 'break-all' }}>{page.target}</Link>
          </Box>
        ))}
        {shown.length < total && <Button size="small" onClick={() => setLimit(n => Math.min(n + STEP, 1000))}
          disabled={limit >= 1000}>{limit >= 1000 ? 'Filter to see more' : 'Show more'}</Button>}
      </Box>
    </Box>
  )
}

/** The inventory: one row per product and version, expanding to its pages. */
export function SoftwareVersions({ project, product, onClearProduct, onOpen }: {
  project: string | null
  product: { id: number; name: string } | null
  onClearProduct: () => void
  onOpen: (page: SoftwareDeploymentRow) => void
}) {
  const [open, setOpen] = useState<string | null>(null)
  const query = useQuery({ queryKey: ['software-versions', project], queryFn: () => softwareApi.versions(project) })
  const rows = (query.data?.items ?? []).filter(r => !product || r.software_id === product.id)
  const toggle = (id: string) => setOpen(current => current === id ? null : id)
  const columns: ColumnDef<SoftwareVersionRow>[] = [
    { field: 'software', headerName: 'Product', flex: 1, minWidth: 200,
      renderCell: p => <Link component="button" underline="hover" aria-expanded={open === p.row.id}
        onClick={e => { e.stopPropagation(); toggle(p.row.id) }}
        sx={{ font: 'inherit', fontWeight: 600, textAlign: 'left' }}>{p.row.software}</Link> },
    { field: 'vendor', headerName: 'Vendor', flex: 0.7, minWidth: 150 },
    { field: 'version', headerName: 'Version', width: 200 },
    { field: 'pages', headerName: 'Pages', width: 110, type: 'number' },
    { field: 'project_code', headerName: 'Engagement', width: 130 },
  ]
  return (
    <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
      {query.error && query.data && <Alert severity="warning">Showing cached inventory: {query.error.message}</Alert>}
      <DataTable rows={rows} columns={columns as ColumnDef[]}
        loading={query.isLoading} error={query.data ? null : query.error} tableId="software-versions"
        hiddenColumns={{ project_code: !project }}
        initialSort={{ field: 'software', sort: 'asc' }}
        extraActions={product && <Button size="small" onClick={onClearProduct}>Clear product: {product.name}</Button>}
        expanded={open} onExpand={setOpen}
        renderDetail={(row: SoftwareVersionRow) => <Pages key={row.id} row={row} onOpen={onOpen} />}
        onRowClick={(row: SoftwareVersionRow) => toggle(row.id)} />
    </Box>
  )
}
