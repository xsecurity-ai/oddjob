import { useMemo, useRef, useState } from 'react'
import { Box, Button } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { SoftwareIntelligence } from '../components/SoftwareIntelligence'
import type { ColumnDef } from '../lib/columns'
import { useRouteParam, parse, replace } from '../lib/route'
import { softwareApi, type SoftwareDeploymentRow } from '../lib/software'

function inspect(row: SoftwareDeploymentRow, tab = 'links', section?: string) {
  replace({ ...parse(window.location.pathname), expand: row.id, tab, section })
}

export function KnownSoftwareView({ project }: {project: string | null}) {
  const selectedId = useRouteParam('expand')
  const container = useRef<HTMLDivElement>(null)
  const [paneHeight, setPaneHeight] = useState(48)
  const query = useQuery({
    queryKey: ['software-deployments', project],
    queryFn: () => softwareApi.deployments(project),
  })
  const selected = query.data?.items.find(r => r.id === selectedId)
  const columns = useMemo<ColumnDef<SoftwareDeploymentRow>[]>(() => [
    { field: 'software', headerName: 'Software', flex: 1, minWidth: 130,
      renderCell: p => <Button size="small" sx={{ textTransform: 'none' }} onClick={e => {
        e.stopPropagation(); inspect(p.row)
      }}>{p.row.software}</Button> },
    { field: 'version', headerName: 'Version · Nuclei', flex: 1, minWidth: 190 },
    { field: 'template_id', headerName: 'Nuclei template', width: 150, sortable: false, filterable: false,
      renderCell: p => <Button size="small" disabled={!p.row.template_id} onClick={e => {
        e.stopPropagation(); inspect(p.row, 'templates', p.row.template_id ?? undefined)
      }}>{p.row.template_id ? `View · r${p.row.template_revision}${p.row.template_has_result ? '' : ' · unrun'}` : 'No template'}</Button> },
    { field: 'confidence', headerName: 'Confidence · agent', width: 170, type: 'number',
      renderCell: p => p.row.confidence === null ? 'Not assessed' : `${p.row.confidence}%` },
    { field: 'target', headerName: 'Target', flex: 2, minWidth: 210 },
    { field: 'source_count', headerName: 'Source', width: 135, type: 'number',
      renderCell: p => <Button size="small" sx={{ color: p.row.source_count ? 'primary.main' : 'text.secondary' }} onClick={e => {
        e.stopPropagation(); inspect(p.row, 'links', 'source')
      }}>{p.row.source_count ? `Located (${p.row.source_count})` : 'Not located'}</Button> },
    { field: 'binary_count', headerName: 'Binaries / builds', width: 165, type: 'number',
      renderCell: p => <Button size="small" sx={{ color: p.row.binary_count ? 'primary.main' : 'text.secondary' }} onClick={e => {
        e.stopPropagation(); inspect(p.row, 'links', 'binary')
      }}>{p.row.binary_count ? `Located (${p.row.binary_count})` : 'Not located'}</Button> },
  ], [])
  const resize = (clientY: number) => {
    const rect = container.current?.getBoundingClientRect()
    if (rect?.height) setPaneHeight(Math.max(25, Math.min(70, 100 * (rect.bottom - clientY) / rect.height)))
  }
  return (
    <Box ref={container} sx={{ height: '100%', flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
      <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
        <DataTable rows={query.data?.items ?? []} columns={columns as ColumnDef[]}
          loading={query.isLoading} error={query.error} tableId="software-deployments"
          initialSort={{ field: 'software', sort: 'asc' }} activeRowId={selected?.id}
          onRowClick={(row: SoftwareDeploymentRow) => inspect(row)} />
      </Box>
      {selected && <>
        <Box role="separator" aria-label="Resize software details" aria-orientation="horizontal"
          aria-valuemin={25} aria-valuemax={70} aria-valuenow={Math.round(paneHeight)} tabIndex={0}
          onPointerDown={e => { e.currentTarget.setPointerCapture(e.pointerId); resize(e.clientY) }}
          onPointerMove={e => { if (e.currentTarget.hasPointerCapture(e.pointerId)) resize(e.clientY) }}
          onPointerUp={e => { if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId) }}
          onKeyDown={e => {
            if (['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(e.key)) {
              e.preventDefault()
              setPaneHeight(h => e.key === 'Home' ? 25 : e.key === 'End' ? 70 : Math.max(25, Math.min(70, h + (e.key === 'ArrowUp' ? 5 : -5))))
            }
          }}
          sx={{ height: 8, flexShrink: 0, cursor: 'row-resize', touchAction: 'none', bgcolor: 'divider',
            '&:hover, &:focus-visible': { bgcolor: 'primary.main' } }} />
        <Box component="section" aria-label="Software details" sx={{ flex: `0 0 ${paneHeight}%`, minHeight: 0, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
          <SoftwareIntelligence key={selected.id} row={selected} onClose={() => replace({
            ...parse(window.location.pathname), expand: undefined, tab: undefined, section: undefined,
          })} />
        </Box>
      </>}
    </Box>
  )
}
