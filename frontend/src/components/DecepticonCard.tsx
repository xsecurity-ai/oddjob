import { useState } from 'react'
import {
  Alert, Box, Button, FormControlLabel, Link, Paper, Stack, Switch, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'

/** Whether a Decepticon engagement folder may be synced into this project,
 *  the token the sync script uses, and what has arrived. */
export function DecepticonCard({ project }: { project: string }) {
  const qc = useQueryClient()
  const { isAdmin } = useAuth()
  const writable = isAdmin(project)
  const [token, setToken] = useState<string | null>(null)
  const [showFiles, setShowFiles] = useState(false)

  const { data } = useQuery({
    queryKey: ['decepticon', project],
    queryFn: () => api.decepticon(project),
    refetchInterval: 30_000,
  })
  const files = useQuery({
    queryKey: ['decepticon-files', project],
    queryFn: () => api.decepticonFiles(project),
    enabled: showFiles,
  })
  const save = useMutation({
    mutationFn: ({ enabled, rotate }: { enabled: boolean; rotate?: boolean }) =>
      api.setDecepticon(project, enabled, rotate),
    onSuccess: (r) => {
      setToken(r.token)
      void qc.invalidateQueries({ queryKey: ['decepticon', project] })
    },
  })

  if (!data) return null
  const base = `/api/projects/${encodeURIComponent(project)}/decepticon/files`
  const command =
    `export ODDJOB_DECEPTICON_TOKEN=${token ?? '<sync token>'}\n` +
    `python3 decepticon_sync.py --server ${window.location.origin} \\\n` +
    `  --folder ~/.decepticon/workspace/<engagement>`

  return (
    <Paper sx={{ p: 2, mt: 2 }}>
      <Typography variant="h6">Decepticon</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
        Sync one Decepticon engagement folder into this project. Findings are filed on
        targets this project already has, timeline entries go to their log books, and
        every file is kept here. Credential files are never sent.
      </Typography>
      <FormControlLabel
        label="Accept syncs for this project"
        control={<Switch checked={data.enabled} disabled={!writable || save.isPending}
                         onChange={(e) => save.mutate({ enabled: e.target.checked })} />} />
      {save.error && <Alert severity="error">{String(save.error)}</Alert>}
      {data.enabled && (
        <Stack spacing={1}>
          {token && (
            <Alert severity="warning">Copy the command now. The token is shown once.</Alert>
          )}
          <Box component="pre" sx={{ m: 0, p: 1, overflowX: 'auto', fontSize: 12 }}>
            {command}
          </Box>
          <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
            <Link href="/api/decepticon/client" download>Download decepticon_sync.py</Link>
            {writable && (
              <Button size="small" onClick={() => save.mutate({ enabled: true, rotate: true })}>
                New token
              </Button>
            )}
          </Stack>
        </Stack>
      )}
      {(data.files > 0 || data.last_sync_at) && (
        <Typography variant="body2" sx={{ mt: 1 }}>
          {data.files} files · {data.findings} findings filed · {data.unmatched} waiting
          for a target
          {data.last_sync_at && ` · last sync ${new Date(data.last_sync_at).toLocaleString()}`}
          {' '}
          <Button size="small" onClick={() => setShowFiles((v) => !v)}>
            {showFiles ? 'Hide files' : 'Show files'}
          </Button>
        </Typography>
      )}
      {showFiles && (
        <Box sx={{ maxHeight: 360, overflow: 'auto' }}>
          {(files.data ?? []).map((f) => (
            <Stack key={f.id} direction="row" spacing={2} sx={{ justifyContent: 'space-between' }}>
              <Link href={`${base}/${f.id}`} download variant="body2">
                {f.engagement}/{f.path}
              </Link>
              <Typography variant="caption" color="text.secondary" noWrap>{f.note}</Typography>
            </Stack>
          ))}
        </Box>
      )}
    </Paper>
  )
}
