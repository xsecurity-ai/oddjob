import { Suspense, lazy, useState } from 'react'
import { Alert, Button, Link, MenuItem, Stack, TextField, Typography } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { STATUS_LABEL, openRepository, repositoriesApi } from '../lib/repositories'

const TestFromSourceDialog = lazy(() => import('./RepositoryDialogs').then((m) => ({ default: m.TestFromSourceDialog })))

/** The repositories linked to one target or one software record. */
export function RepositoryLinks({ project, targetId, softwareId, canWrite, onFollow }: {
  project: string; targetId?: number; softwareId?: number; canWrite: boolean; onFollow?: () => void
}) {
  const qc = useQueryClient()
  const by = targetId ? { target_id: targetId } : { software_id: softwareId }
  const [adding, setAdding] = useState(false)
  const [testing, setTesting] = useState<number | null>(null)
  const detail = useQuery({ queryKey: ['repository', testing], queryFn: () => repositoriesApi.get(testing!), enabled: !!testing })
  const linked = useQuery({ queryKey: ['repositories', project, by], queryFn: () => repositoriesApi.list(project, by) })
  const all = useQuery({ queryKey: ['repositories', project], queryFn: () => repositoriesApi.list(project), enabled: adding })
  const link = useMutation({ mutationFn: (id: number) => repositoriesApi.link(id, by),
    onSuccess: () => { setAdding(false); void qc.invalidateQueries({ queryKey: ['repositories'] }) } })
  const rows = linked.data ?? []
  const rest = (all.data ?? []).filter((r) => !rows.some((x) => x.id === r.id))
  return <Stack spacing={0.5} sx={{ alignItems: 'flex-start' }}>
    {linked.error && <Alert severity="warning">Could not load repositories: {linked.error.message}</Alert>}
    {linked.isSuccess && !rows.length && <Typography variant="caption" color="text.secondary">No repositories are linked.</Typography>}
    {rows.map((r) => <Stack key={r.id} direction="row" spacing={1} sx={{ alignItems: 'center' }}><Link component="button" sx={{ textAlign: 'left' }} onClick={() => {
      onFollow?.()
      openRepository(project, r.id)
    }}>{[r.owner, r.name].filter(Boolean).join('/')} ({STATUS_LABEL[r.status] ?? r.status}, {r.findings} findings)</Link>
      {targetId && canWrite && r.commit && <Button size="small" onClick={() => setTesting(r.id)}>Test from source</Button>}
    </Stack>)}
    {testing && detail.data && <Suspense fallback={null}><TestFromSourceDialog repo={detail.data} targetId={targetId} onClose={() => setTesting(null)} /></Suspense>}
    {testing && detail.error && <Alert severity="error">{detail.error.message}</Alert>}
    {canWrite && !adding && <Button size="small" onClick={() => setAdding(true)}>Link repository</Button>}
    {adding && <TextField select size="small" label="Repository" value="" sx={{ minWidth: 260 }} disabled={link.isPending}
      helperText={all.isSuccess && !rest.length ? 'There is no other repository in this project.' : undefined}
      onChange={(e) => link.mutate(Number(e.target.value))}>
      {rest.map((r) => <MenuItem key={r.id} value={r.id}>{[r.owner, r.name].filter(Boolean).join('/')}</MenuItem>)}
    </TextField>}
    {link.error && <Alert severity="error">{link.error.message}</Alert>}
  </Stack>
}
