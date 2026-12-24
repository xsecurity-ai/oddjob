import { useRef, useState } from 'react'
import { Alert, Box, Button } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { SoftwareExposure } from '../components/SoftwareExposure'
import { SoftwarePivot } from '../components/SoftwarePivot'
import { SoftwareVersions } from '../components/SoftwareVersions'
import { SoftwareIntelligence } from '../components/SoftwareIntelligence'
import type { ColumnDef } from '../lib/columns'
import { useRouteParam, parse, replace } from '../lib/route'
import { softwareApi, type SoftwareCatalogRow } from '../lib/software'

function details(id: string, tab = 'documentation') {
  return { ...parse(window.location.pathname), expand: id, tab, section: undefined }
}

const catalogColumns: ColumnDef<SoftwareCatalogRow>[] = [
  { field: 'name', headerName: 'Product', flex: 1, minWidth: 180 },
  { field: 'vendor', headerName: 'Vendor', flex: 1, minWidth: 150 },
  { field: 'project_code', headerName: 'Engagement', width: 125 },
  { field: 'deployments', headerName: 'Deployments', width: 125, type: 'number' },
  { field: 'documented', headerName: 'Documented', width: 125, type: 'number' },
]

export function SoftwareView({ project }: {project: string | null}) {
  const selectedId = useRouteParam('expand')
  const tab = useRouteParam('tab')
  // Keep summary links usable without a second navigation bar above the inventory.
  const mode = !selectedId && (tab === 'catalog' || tab === 'byversion' || tab === 'bytarget' || (tab === 'exposure' && project))
    ? tab : 'deployments'
  const [product, setProduct] = useState<SoftwareCatalogRow | null>(null)
  const container = useRef<HTMLDivElement>(null)
  const [paneHeight, setPaneHeight] = useState(36)
  const query = useQuery({
    queryKey: ['software-deployments', project], queryFn: () => softwareApi.deployments(project),
    enabled: mode === 'byversion' || mode === 'bytarget' || !!selectedId,
  })
  const catalog = useQuery({ queryKey: ['software-catalog', project], queryFn: () => softwareApi.catalog(project),
    enabled: mode === 'catalog' })
  const selected = query.data?.items.find(r => r.id === selectedId)
  const showInventory = () => {
    setProduct(null)
    replace({ ...parse(window.location.pathname), expand: undefined, section: undefined, tab: undefined })
  }
  const openIntel = (id: string) => replace(details(id, 'links'))
  const resize = (clientY: number) => {
    const rect = container.current?.getBoundingClientRect()
    if (rect?.height) setPaneHeight(Math.max(25, Math.min(70, 100 * (rect.bottom - clientY) / rect.height)))
  }
  return (
    <Box ref={container} sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
      {mode !== 'deployments' && <Button size="small" sx={{ alignSelf: 'flex-start' }} onClick={showInventory}>Back to inventory</Button>}
      {mode === 'catalog' ? <DataTable rows={catalog.data?.items ?? []} columns={catalogColumns as ColumnDef[]}
        loading={catalog.isLoading} error={catalog.error} tableId="software-catalog"
        initialSort={{ field: 'name', sort: 'asc' }} onRowClick={(row: SoftwareCatalogRow) => {
          showInventory()
          setProduct(row)
        }} /> : mode === 'exposure' && project ? <SoftwareExposure project={project}
          onIntel={(sid, did) => openIntel(`${sid}:${did}`)} /> : mode === 'byversion' || mode === 'bytarget' ? (
        <SoftwarePivot axis={mode === 'byversion' ? 'version' : 'target'}
          rows={query.data?.items ?? []} loading={query.isLoading} error={query.error} onIntel={openIntel} />
      ) : <>
        {selectedId && query.error && <Alert severity="error">Could not open the page details: {query.error.message}</Alert>}
        {selectedId && query.isSuccess && !query.isFetching && !selected &&
          <Alert severity="info" onClose={showInventory}>This deployment is no longer in the inventory.</Alert>}
        <SoftwareVersions project={project} product={product} onClearProduct={() => setProduct(null)}
          onOpen={page => replace(details(page.id))} />
      </>}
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
