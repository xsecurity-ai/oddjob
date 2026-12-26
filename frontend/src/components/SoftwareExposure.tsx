import { useMemo, useState } from 'react'
import { Alert, Box, Button, Checkbox, Chip, FormControlLabel, Link, Typography } from '@mui/material'
import { useMutation, useQuery } from '@tanstack/react-query'
import { DataTable } from './DataTable'
import { SubTable, type SubColumn } from './SubTable'
import type { ColumnDef } from '../lib/columns'
import { softwareApi, type ExposureCve, type ExposureEndpoint, type ExposureRow } from '../lib/software'

const TIER_COLOR: Record<string, 'error' | 'warning' | 'info' | 'default'> = {
  critical: 'error', high: 'warning', medium: 'info', low: 'default', info: 'default',
}
const CONFIDENCE_HELP: Record<string, string> = {
  established: 'A researcher established this version in Known Software',
  reported: 'A scanner or banner reported this version; not independently verified',
  family: 'Only a release family is known (e.g. 2.4.x)',
  'distro build': 'A distribution build: fixes are often backported, so a range match is weaker',
  unknown: 'No version recorded; CVEs cannot be matched until one is established',
}
const cell = { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } as const

type Exploit = ExposureRow['exploits'][number]

const cveColumns: SubColumn<ExposureCve>[] = [
  { key: 'cve', header: 'CVE', width: 140, value: c => c.cve,
    render: c => <Link href={`https://nvd.nist.gov/vuln/detail/${c.cve}`} target="_blank" rel="noreferrer">{c.cve}</Link> },
  { key: 'cvss', header: 'CVSS', width: 60, align: 'right', value: c => c.cvss ?? -1,
    render: c => c.cvss ?? '—' },
  { key: 'signals', header: 'Signals', width: 170,
    value: c => (c.kev ? 4 : 0) + (c.exploit ? 2 : 0) + (c.epss ?? 0),
    render: c => <Box sx={{ display: 'flex', gap: 0.5 }}>
      {c.kev && <Chip size="small" color="error" label="KEV" title={`On CISA KEV${c.kev_added ? ` since ${c.kev_added}` : ''}`} />}
      {c.exploit && <Chip size="small" color="warning" label="exploit" title="Exploit-DB has an entry naming this CVE" />}
      {c.epss != null && c.epss >= 0.1 && <Chip size="small" variant="outlined" label={`EPSS ${c.epss.toFixed(2)}`} />}
    </Box> },
  { key: 'summary', header: 'Summary', grow: true, render: c => <span title={c.summary}>{c.summary}</span> },
]

const exploitColumns: SubColumn<Exploit>[] = [
  { key: 'edb', header: 'Exploit', width: 110, value: x => x.edb_id,
    render: x => <Link href={`https://www.exploit-db.com/exploits/${x.edb_id}`} target="_blank" rel="noreferrer">EDB-{x.edb_id}</Link> },
  { key: 'title', header: 'Title', grow: true, value: x => x.title, render: x => <span title={x.title}>{x.title}</span> },
  { key: 'cves', header: 'CVEs', width: 180, render: x => x.cves.join(', ') },
  { key: 'verified', header: 'Verified', width: 80, value: x => Number(x.verified), render: x => x.verified ? 'yes' : '—' },
]

function endpointColumns(onIntel: (e: ExposureEndpoint) => void): SubColumn<ExposureEndpoint>[] {
  return [
    { key: 'endpoint', header: 'Endpoint', width: 280, value: e => e.endpoint, render: e => e.endpoint },
    { key: 'software', header: 'Reported', width: 200, value: e => `${e.label} ${e.version_raw}`,
      render: e => <span title={`Reported as "${e.label}" ${e.version_raw}${e.distro ? ` (distro build ${e.distro})` : ''}`}>
        {e.label} {e.version_raw}</span> },
    { key: 'confidence', header: 'Confidence', width: 110, value: e => e.confidence,
      render: e => <span title={CONFIDENCE_HELP[e.confidence]}>{e.confidence}</span> },
    { key: 'sources', header: 'Sources', grow: true, render: e => <span title={e.sources.join('\n')}>
      {e.conflicting_versions.length > 0 && <Box component="span" sx={{ color: 'warning.main', mr: 1 }}
        title="Other observations of this endpoint reported different versions">
        also seen: {e.conflicting_versions.join(', ')}</Box>}
      {e.sources.join(' · ')}
    </span> },
    { key: 'intel', header: '', width: 70, align: 'right',
      render: e => e.software_id != null && e.deployment_id && <Button size="small" sx={{ py: 0, minWidth: 0 }}
        onClick={() => onIntel(e)}>Intel</Button> },
  ]
}

export function ExposureDetail({ row, project, onIntel }: {
  row: ExposureRow; project: string; onIntel: (e: ExposureEndpoint) => void
}) {
  const queue = useMutation({ mutationFn: () => softwareApi.queueConfirm(project, row.confirm!) })
  return (
    <Box sx={{ px: 2, py: 1.5, display: 'flex', flexDirection: 'column', gap: 1.5 }}>
      <Box>
        <Typography variant="caption" color="text.secondary">Why this priority</Typography>
        {row.reasons.length ? row.reasons.map(r => <Box key={r} sx={{ fontSize: 12.5 }}>• {r}</Box>)
          : <Box sx={{ fontSize: 12.5 }}>Nothing in the local corpus places this version in a CVE range.</Box>}
      </Box>
      {row.confirm && <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
        <Button size="small" variant="contained" disabled={queue.isPending || queue.isSuccess}
          onClick={() => queue.mutate()} title={row.confirm.note}>
          Queue nuclei confirmation
        </Button>
        <Typography variant="caption" color="text.secondary" sx={{ ...cell, flex: 1 }}
          title={`${(row.confirm.args.targets as string[]).join(' ')}\n${String(row.confirm.args.extra)}`}>
          {(row.confirm.args.targets as string[]).length} endpoint(s), {String(row.confirm.args.extra).split('-id ')[1]?.split(',').length ?? 0} CVE template id(s); scope and rules of engagement apply
        </Typography>
        {queue.isSuccess && <Alert severity="success" sx={{ py: 0 }}>
          Queued task {queue.data.id}.{queue.data.warning ? ` ${queue.data.warning}` : ''} Matches import as findings.
        </Alert>}
        {queue.isError && <Alert severity="error" sx={{ py: 0 }}>{(queue.error as Error).message}</Alert>}
      </Box>}
      <Box>
        <Typography variant="caption" color="text.secondary">
          {row.endpoints.length} endpoint(s) on {row.hosts.length} host(s)
        </Typography>
        <SubTable label="Endpoints" rows={row.endpoints} columns={endpointColumns(onIntel)}
          rowKey={e => `${e.host}:${e.port}:${e.endpoint}`} />
      </Box>
      {row.affected.length > 0 && <Box>
        <Typography variant="caption" color="text.secondary">
          CVEs whose NVD range contains {row.version}
          {row.affected_total > row.affected.length ? ` (first ${row.affected.length} of ${row.affected_total})` : ''}
        </Typography>
        <SubTable label="CVEs in range" rows={row.affected} columns={cveColumns} rowKey={c => c.cve} />
      </Box>}
      {row.indeterminate.length > 0 && <Box>
        <Typography variant="caption" color="text.secondary">
          Could not compare with {row.version} — check these by hand
        </Typography>
        <SubTable label="CVEs to check by hand" rows={row.indeterminate} columns={cveColumns} rowKey={c => c.cve} />
      </Box>}
      {row.exploits.length > 0 && <Box>
        <Typography variant="caption" color="text.secondary">Public exploits (Exploit-DB)</Typography>
        <SubTable label="Public exploits" rows={row.exploits} columns={exploitColumns} rowKey={x => x.edb_id} />
      </Box>}
      {row.product_level_cves > 0 && <Typography variant="caption" color="text.secondary">
        {row.product_level_cves} more CVE(s) name {row.product} without a usable version bound
        {row.version ? '' : ' — establish the version to test them'}; not counted.
      </Typography>}
    </Box>
  )
}

export function SoftwareExposure({ project, onIntel }: {
  project: string; onIntel: (softwareId: number, deploymentId: string) => void
}) {
  const [includeNoise, setIncludeNoise] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const query = useQuery({
    queryKey: ['software-exposure', project, includeNoise],
    queryFn: () => softwareApi.exposure(project, includeNoise),
  })
  const columns = useMemo<ColumnDef<ExposureRow>[]>(() => [
    { field: 'priority', headerName: 'Priority', width: 110, type: 'number',
      renderCell: p => <Box sx={{ display: 'flex', gap: 0.75, alignItems: 'center' }} title={p.row.reasons.join('\n')}>
        <Box component="span" sx={{ width: 24, textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>{p.row.priority}</Box>
        <Chip size="small" label={p.row.tier} color={TIER_COLOR[p.row.tier]} variant={p.row.tier === 'info' ? 'outlined' : 'filled'} />
      </Box> },
    { field: 'product', headerName: 'Product', width: 190,
      renderCell: p => <Box component="span" sx={cell} title={`${p.row.product} (${p.row.cpe.join(', ') || 'no CPE mapping'})`}>{p.row.product}</Box> },
    { field: 'version', headerName: 'Version', width: 110,
      renderCell: p => <Box component="span" sx={{ ...cell, color: p.row.version ? 'text.primary' : 'text.secondary' }}>
        {p.row.version || 'unknown'}{p.row.version_kind === 'family' ? '.x' : ''}</Box> },
    { field: 'version_confidence', headerName: 'Confidence', width: 110,
      renderCell: p => <Box component="span" sx={{ ...cell, color: 'text.secondary' }}
        title={CONFIDENCE_HELP[p.row.version_confidence]}>{p.row.version_confidence}</Box> },
    { field: 'host_count', headerName: 'Hosts', width: 70, type: 'number',
      valueGetter: (_v, row) => row.hosts.length,
      renderCell: p => <Box component="span" title={p.row.hosts.join('\n')}>{p.row.hosts.length}</Box> },
    { field: 'affected_total', headerName: 'CVEs in range', width: 150, type: 'number',
      renderCell: p => <Box sx={{ display: 'flex', gap: 0.5, alignItems: 'center' }}>
        <Box component="span" sx={{ fontVariantNumeric: 'tabular-nums' }}>{p.row.affected_total || '—'}</Box>
        {p.row.kev && <Chip size="small" color="error" label="KEV" />}
        {p.row.indeterminate.length > 0 && <Chip size="small" variant="outlined" label={`${p.row.indeterminate.length} ?`}
          title="Ranges that could not be compared with this version" />}
      </Box> },
    { field: 'max_cvss', headerName: 'Max CVSS', width: 90, type: 'number',
      renderCell: p => <Box component="span" sx={{ fontVariantNumeric: 'tabular-nums' }}>{p.row.max_cvss ?? '—'}</Box> },
    { field: 'exploit_count', headerName: 'Exploits', width: 80, type: 'number',
      valueGetter: (_v, row) => row.exploits.length,
      renderCell: p => <Box component="span">{p.row.exploits.length || '—'}</Box> },
    { field: 'reasons', headerName: 'Why', flex: 1, minWidth: 220, sortable: false,
      valueGetter: (_v, row) => row.reasons.join('; '),
      renderCell: p => <Box component="span" sx={{ ...cell, color: 'text.secondary' }} title={p.row.reasons.join('\n')}>
        {p.row.reasons.join('; ') || '—'}</Box> },
  ], [])
  const data = query.data
  return (
    <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
      {data?.summary.ranges_missing && <Alert severity="info" sx={{ mb: 1, py: 0 }}>
        Some CVE records predate version-range storage; the next NVD sync fills them in. Until then
        wildcard CPEs count as product-level only, never as matches.
      </Alert>}
      <DataTable rows={data?.items ?? []} columns={columns as ColumnDef[]}
        loading={query.isLoading} error={query.error} tableId="software-exposure"
        exportAll={() => softwareApi.exposureAll(project, includeNoise)}
        initialSort={{ field: 'priority', sort: 'desc' }}
        expanded={open} onExpand={setOpen}
        renderDetail={(row: ExposureRow) => <ExposureDetail row={row} project={project}
          onIntel={e => onIntel(e.software_id!, e.deployment_id!)} />}
        extraActions={<FormControlLabel sx={{ ml: 1 }} control={<Checkbox size="small" checked={includeNoise}
          onChange={e => setIncludeNoise(e.target.checked)} />}
          label={`Show version-less labels${data && !includeNoise && data.hidden_noise ? ` (${data.hidden_noise} hidden)` : ''}`} />}
        note={(data ? `${data.summary.groups} product versions · ${data.summary.with_affected_cves} with CVEs in range · ${data.summary.kev} with KEV · ${data.summary.version_unknown} version unknown. ` : '')
          // The ranking is cached server-side (#538); say how old it is rather
          // than let a cached answer pass for a fresh one.
          + (data?.computed_at ? `Ranked ${new Date(data.computed_at).toLocaleTimeString()}. ` : '')
          // Scans have written since that ranking; a rebuild is under way (#545).
          + (data?.stale ? 'Newer scan results are being ranked. ' : '')
          + (data?.caveat ?? '')} />
    </Box>
  )
}
