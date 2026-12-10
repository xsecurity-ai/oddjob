import { useMemo, useRef, useState } from 'react'
import { Box, Button, ToggleButton, ToggleButtonGroup, Typography, alpha } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { SoftwareExposure } from '../components/SoftwareExposure'
import { SoftwarePivot } from '../components/SoftwarePivot'
import { SoftwareIntelligence } from '../components/SoftwareIntelligence'
import type { ColumnDef } from '../lib/columns'
import { useRouteParam, parse, replace } from '../lib/route'
import { softwareApi, type SoftwareDeploymentRow } from '../lib/software'

function inspect(row: SoftwareDeploymentRow, tab = 'links', section?: string) {
  replace({ ...parse(window.location.pathname), expand: row.id, tab, section })
}

const uiFont = '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
const cellText = { minWidth: 0, maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } as const
const cellAction = {
  ...cellText, display: 'block', p: 0, borderRadius: 0,
  fontSize: 'inherit', fontWeight: 500, lineHeight: 'inherit', textAlign: 'left',
  color: 'text.primary',
  '&:hover': { bgcolor: 'transparent', textDecoration: 'underline', textUnderlineOffset: '3px' },
  '&.Mui-focusVisible': { outline: '2px solid currentColor', outlineOffset: 2 },
} as const

type Mode = 'byversion' | 'bytarget' | 'exposure' | 'deployments'

export function KnownSoftwareView({ project }: {project: string | null}) {
  const selectedId = useRouteParam('expand')
  // By Version first: the inventory read the way it is usually asked about --
  // what software, at what version, and where. A link to one deployment
  // (`expand=<software>:<deployment>`) still lands on the deployment list,
  // where that row's Intel opens.
  const [mode, setMode] = useState<Mode>(
    selectedId?.includes(':') ? 'deployments' : 'byversion')
  const container = useRef<HTMLDivElement>(null)
  const [paneHeight, setPaneHeight] = useState(48)
  const query = useQuery({
    queryKey: ['software-deployments', project],
    queryFn: () => softwareApi.deployments(project),
    // By Version, By Target and Deployments are three readings of the same
    // deployment inventory; only Exposure runs its own query.
    enabled: mode !== 'exposure',
  })
  const selected = query.data?.items.find(r => r.id === selectedId)
  const columns = useMemo<ColumnDef<SoftwareDeploymentRow>[]>(() => [
    { field: 'software', headerName: 'Software', width: 170,
      renderCell: p => <Button size="small" title={p.row.software} sx={cellAction} onClick={e => {
        e.stopPropagation(); inspect(p.row)
      }}>{p.row.software}</Button> },
    { field: 'version', headerName: 'Version (Nuclei)', width: 190,
      renderCell: p => <Box component="span" sx={cellText} title={`Nuclei-derived version: ${p.row.version}`}>{p.row.version}</Box> },
    { field: 'reported_version', headerName: 'Reported', width: 120,
      renderCell: p => <Box component="span" sx={{ ...cellText, color: 'text.secondary' }}
        title="What the inventory reported when this deployment was recorded; not verified">{p.row.reported_version ?? '—'}</Box> },
    { field: 'template_id', headerName: 'Nuclei template', width: 130, sortable: false, filterable: false,
      renderCell: p => <Button size="small" disabled={!p.row.template_id} sx={cellAction}
        title={p.row.template_id ? `View template revision ${p.row.template_revision}${p.row.template_has_result ? ' used for this version' : ' (not run)'}` : 'No template attached'} onClick={e => {
        e.stopPropagation(); inspect(p.row, 'templates', p.row.template_id ?? undefined)
      }}>{p.row.template_id ? `r${p.row.template_revision}${p.row.template_has_result ? '' : ' · not run'}` : 'No template'}</Button> },
    { field: 'confidence', headerName: 'Confidence', width: 110, type: 'number', align: 'right',
      renderCell: p => <Box component="span" sx={{ ...cellText, fontVariantNumeric: 'tabular-nums', color: p.row.confidence === null ? 'text.secondary' : 'text.primary' }}
        title={p.row.confidence === null ? 'Not assessed by an agent' : `Agent-written confidence${p.row.confidence_by ? ` · ${p.row.confidence_by}` : ''}`}>
        {p.row.confidence === null ? '—' : `${p.row.confidence}%`}</Box> },
    { field: 'target', headerName: 'Target', flex: 1, minWidth: 210,
      renderCell: p => <Box component="span" sx={cellText} title={p.row.target}>{p.row.target}</Box> },
    { field: 'source_count', headerName: 'Source', width: 95, type: 'number',
      renderCell: p => p.row.source_count ? <Button size="small" sx={cellAction} title="View source code links" onClick={e => {
        e.stopPropagation(); inspect(p.row, 'links', 'source')
      }}>{p.row.source_count} {p.row.source_count === 1 ? 'link' : 'links'}</Button> : <Box component="span" color="text.secondary" title="No source code links recorded">—</Box> },
    { field: 'binary_count', headerName: 'Binaries / builds', width: 140, type: 'number',
      renderCell: p => p.row.binary_count ? <Button size="small" sx={cellAction} title="View binary and build artifact links" onClick={e => {
        e.stopPropagation(); inspect(p.row, 'links', 'binary')
      }}>{p.row.binary_count} {p.row.binary_count === 1 ? 'link' : 'links'}</Button> : <Box component="span" color="text.secondary" title="No binary or build artifact links recorded">—</Box> },
  ], [])
  const resize = (clientY: number) => {
    const rect = container.current?.getBoundingClientRect()
    if (rect?.height) setPaneHeight(Math.max(25, Math.min(70, 100 * (rect.bottom - clientY) / rect.height)))
  }
  return (
    <Box ref={container} sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0, display: 'flex', flexDirection: 'column',
      fontFamily: uiFont,
      '&& [role="table"], && .MuiButton-root, && .MuiInputBase-root, && .MuiInputBase-input, && .MuiTypography-root, && .MuiTab-root, && .MuiTableCell-root': {
        fontFamily: uiFont, letterSpacing: 0, textTransform: 'none', textShadow: 'none',
      },
      '&& .MuiButton-root': { lineHeight: 1.4 },
      '&& .MuiPaper-root': { boxShadow: 'none', backdropFilter: 'none', bgcolor: 'background.paper',
        borderColor: theme => alpha(theme.palette.text.primary, 0.14) },
      '&& .head-label': { fontFamily: uiFont, fontSize: 12, fontWeight: 600, letterSpacing: 0,
        textTransform: 'none', color: 'text.secondary', textShadow: 'none' },
      '&& .thead': { bgcolor: 'background.paper', borderBottomColor: theme => alpha(theme.palette.text.primary, 0.16) },
      '&& .sort-mark svg': { color: 'text.secondary' },
      '&& [role="columnheader"]': { minHeight: 32 },
      '&& [role="cell"]': { fontSize: 12.5, lineHeight: 1.4 },
      '&& .custom': { width: '100%' },
      '&& [role="cell"] .custom': { justifyContent: 'inherit' },
      '&& .tbody [role="row"]': { minHeight: 'calc(var(--rowh, 34px) - 6px)',
        borderBottomColor: theme => alpha(theme.palette.text.primary, 0.08) },
      '&& .tbody [role="row"]:hover': { bgcolor: 'action.hover' },
      '&& .tbody [role="row"].ticked, && .tbody [role="row"].ticked:hover': { bgcolor: 'action.selected' },
    }}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 1, flexShrink: 0 }}>
        <ToggleButtonGroup size="small" exclusive value={mode} onChange={(_e, v) => v && setMode(v)}
          aria-label="Known Software view">
          <ToggleButton value="byversion" sx={{ textTransform: 'none', py: 0.25 }}>By Version</ToggleButton>
          <ToggleButton value="bytarget" sx={{ textTransform: 'none', py: 0.25 }}>By Target</ToggleButton>
          <ToggleButton value="exposure" disabled={!project} sx={{ textTransform: 'none', py: 0.25 }}>Exposure</ToggleButton>
          <ToggleButton value="deployments" sx={{ textTransform: 'none', py: 0.25 }}>Deployments</ToggleButton>
        </ToggleButtonGroup>
        <Typography variant="caption" color="text.secondary">
          {mode === 'byversion'
            ? 'One row per unique product and version; expand to the targets that have it.'
            : mode === 'bytarget'
            ? 'One row per target; expand to the software and versions it runs.'
            : mode === 'exposure'
            ? 'Grouped by product and version across hosts, ranked by CVEs whose range contains the version.'
            : !project ? 'Select an engagement to rank its software exposure.' : 'One row per product deployment, with its research Intel.'}
        </Typography>
      </Box>
      {mode === 'exposure' && project ? <SoftwareExposure project={project} onIntel={(sid, did) => {
        setMode('deployments')
        replace({ ...parse(window.location.pathname), expand: `${sid}:${did}`, tab: 'links', section: undefined })
      }} /> : mode === 'byversion' || mode === 'bytarget' ? (
        <SoftwarePivot axis={mode === 'byversion' ? 'version' : 'target'}
          rows={query.data?.items ?? []} loading={query.isLoading} error={query.error}
          note={query.data ? `${query.data.items.length} deployment(s)` : undefined}
          onIntel={depId => {
            setMode('deployments')
            replace({ ...parse(window.location.pathname), expand: depId, tab: 'links', section: undefined })
          }} />
      ) : <>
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
      </>}
    </Box>
  )
}
