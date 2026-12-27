import { lazy, Suspense, useState } from 'react'
import { Box, Button, Tab, Tabs, Typography } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { AddRepositoryDialog } from '../components/RepositoryDialogs'
import { RepositoryDetails, closeRepository } from '../components/RepositoryDetails'
import { useAuth } from '../lib/auth'
import type { ColumnDef } from '../lib/columns'
import {
  ACCESS_LABEL, PROVIDER_LABEL, STATUS_LABEL, openRepository, repositoriesApi, shortCommit, type RepositoryRow,
} from '../lib/repositories'
import { push, useRouteParam } from '../lib/route'

const Binaries = lazy(() => import('../components/Binaries').then((m) => ({ default: m.Binaries })))

const columns: ColumnDef<RepositoryRow>[] = [
  { field: 'name', headerName: 'Repository', flex: 1, minWidth: 220, valueGetter: (v, r) => [r.owner, v].filter(Boolean).join('/') },
  { field: 'provider', headerName: 'Provider', width: 140, valueGetter: (v) => PROVIDER_LABEL[v] ?? v },
  { field: 'access', headerName: 'Access', width: 180, valueGetter: (v) => ACCESS_LABEL[v] ?? v },
  { field: 'authorized_at', headerName: 'Authorized', width: 125, valueGetter: (v) => (v ? 'Yes' : 'Not yet') },
  { field: 'status', headerName: 'Status', width: 115, valueGetter: (v) => STATUS_LABEL[v] ?? v },
  { field: 'findings', headerName: 'Findings', width: 105, type: 'number' },
  { field: 'commit', headerName: 'Commit', width: 115, valueGetter: (v) => shortCommit(v) },
  { field: 'pulled_at', headerName: 'Last pulled', width: 185, type: 'dateTime',
    renderCell: ({ row }) => (row.pulled_at ? new Date(row.pulled_at).toLocaleString() : '—') },
  { field: 'size_bytes', headerName: 'Size (MB)', width: 105, type: 'number', valueGetter: (v) => Math.round(v / 104857.6) / 10 },
]

export function RepositoriesView({ project }: { project: string | null }) {
  const { canWrite } = useAuth()
  const id = Number(useRouteParam('expand')) || null
  const binaries = useRouteParam('tab') === 'binaries'
  const [adding, setAdding] = useState(false)
  const q = useQuery({ queryKey: ['repositories', project], queryFn: () => repositoriesApi.list(project!), enabled: !!project && !binaries })
  if (!project) return <Typography sx={{ p: 2 }} color="text.secondary">Choose a project to see its repositories.</Typography>
  return (
  <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
    {!id && <Tabs value={binaries ? 'binaries' : 'repositories'} aria-label="Source and programs" sx={{ minHeight: 36, borderBottom: 1, borderColor: 'divider' }}
      onChange={(_, t) => push({ view: 'repositories', project, tab: t === 'binaries' ? t : undefined })}>
      <Tab value="repositories" label="Repositories" sx={{ minHeight: 36 }} />
      <Tab value="binaries" label="Binaries" sx={{ minHeight: 36 }} />
    </Tabs>}
    {binaries ? <Suspense fallback={null}><Binaries project={project} id={id} /></Suspense>
      : id ? <RepositoryDetails key={id} id={id} onClose={closeRepository} />
      : <DataTable rows={q.data ?? []} columns={columns as ColumnDef[]} loading={q.isLoading} error={q.error} tableId="repositories" project={project}
        initialSort={{ field: 'name', sort: 'asc' }} onRowClick={(r: RepositoryRow) => openRepository(project, r.id)}
        extraActions={canWrite(project) && <Button size="small" variant="outlined" onClick={() => setAdding(true)}>Add repository</Button>} />}
    {adding && <AddRepositoryDialog project={project} onClose={() => setAdding(false)} />}
  </Box>
  )
}
