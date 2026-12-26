import { useMemo, useState } from 'react'
import {
  Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel,
  MenuItem, Stack, Switch, TextField, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from './DataTable'
import { api, type LlmConnection, type LlmConnectionIn } from '../lib/api'
import type { ColumnDef } from '../lib/columns'
import { neon } from '../theme'

/** Named model connections beside the one set above. Work on a project that
 *  has not chosen a model takes them in turn. */
export function ModelConnectionsCard() {
  const qc = useQueryClient()
  const list = useQuery({ queryKey: ['llm-connections'], queryFn: api.llmConnections })
  const [editing, setEditing] = useState<LlmConnection | 'new' | null>(null)
  const done = () => void qc.invalidateQueries({ queryKey: ['llm-connections'] })
  const remove = useMutation({ mutationFn: api.deleteLlmConnection, onSuccess: done })
  const columns = useMemo<ColumnDef<LlmConnection>[]>(() => [
    { field: 'name', headerName: 'Name', flex: 1, minWidth: 140 },
    { field: 'provider', headerName: 'Provider', width: 110 },
    { field: 'model', headerName: 'Model', flex: 1, minWidth: 160 },
    { field: 'enabled', headerName: 'On', width: 80,
      renderCell: ({ row: c }) => (c.enabled ? 'Yes' : 'No') },
    { field: 'token_set', headerName: 'Token', width: 90,
      renderCell: ({ row: c }) => (c.token_set ? 'Set' : 'None') },
    { field: 'projects_pinned', headerName: 'Pinned', width: 90, type: 'number' },
    { field: 'actions', headerName: '', width: 160, sortable: false, filterable: false,
      renderCell: ({ row: c }) => <Stack direction="row">
        <Button size="small" onClick={() => setEditing(c)}>Edit</Button>
        <Button size="small" color="error" disabled={remove.isPending}
          onClick={() => remove.mutate(c.id)}>Delete</Button>
      </Stack> },
  ], [remove])
  return (
    <Box>
      <Typography variant="subtitle2" sx={{ mb: 0.5 }}>More model connections</Typography>
      <Typography sx={{ fontSize: 12, color: neon.muted, mb: 1 }}>
        A project that chose no model of its own uses the one above and these in turn, and falls
        over to the next when one fails. A project can be pinned to one in its configuration.
      </Typography>
      {remove.error && <Alert severity="error" sx={{ mb: 1 }}>{(remove.error as Error).message}</Alert>}
      <Box sx={{ height: 320, display: 'flex', flexDirection: 'column' }}>
        <DataTable rows={list.data ?? []} columns={columns as ColumnDef[]} tableId="llm-connections"
          loading={list.isLoading} error={list.error} siteWideExport
          extraActions={<Button size="small" variant="outlined"
            onClick={() => setEditing('new')}>Add connection</Button>} />
      </Box>
      {editing && <ConnectionDialog key={editing === 'new' ? 'new' : editing.id}
        row={editing === 'new' ? null : editing}
        onClose={() => setEditing(null)} onSaved={() => { done(); setEditing(null) }} />}
    </Box>
  )
}

function ConnectionDialog({ row, onClose, onSaved }: {
  row: LlmConnection | null; onClose: () => void; onSaved: () => void
}) {
  const [f, setF] = useState({
    name: row?.name ?? '', provider: row?.provider ?? 'anthropic', model: row?.model ?? '',
    base_url: row?.base_url ?? '', token: '', enabled: row?.enabled ?? true,
    price_in: row?.price_in?.toString() ?? '', price_out: row?.price_out?.toString() ?? '',
  })
  const save = useMutation({
    mutationFn: () => {
      const body: LlmConnectionIn = {
        name: f.name.trim(), provider: f.provider as LlmConnection['provider'],
        model: f.model.trim(), base_url: f.base_url.trim() || null, enabled: f.enabled,
        price_in: f.price_in ? Number(f.price_in) : null,
        price_out: f.price_out ? Number(f.price_out) : null,
        // Left empty, a stored token stays.
        ...(f.token ? { token: f.token } : {}),
      }
      return row ? api.editLlmConnection(row.id, body) : api.addLlmConnection(body)
    },
    onSuccess: onSaved,
  })
  const field = (key: 'name' | 'model' | 'base_url' | 'token' | 'price_in' | 'price_out',
                 label: string, type = 'text', help?: string) => (
    <TextField size="small" label={label} type={type} value={f[key]} helperText={help}
      autoComplete="off" onChange={(e) => setF({ ...f, [key]: e.target.value })} />
  )
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{row ? `Edit ${row.name}` : 'Add a model connection'}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          {save.error && <Alert severity="error">{(save.error as Error).message}</Alert>}
          {field('name', 'Name')}
          <TextField select size="small" label="Provider" value={f.provider}
            onChange={(e) => setF({ ...f, provider: e.target.value as LlmConnection['provider'] })}>
            <MenuItem value="anthropic">anthropic</MenuItem>
            <MenuItem value="openai">openai</MenuItem>
            <MenuItem value="local">local</MenuItem>
          </TextField>
          {field('model', 'Model')}
          {f.provider === 'local' && field('base_url', 'Base URL')}
          {field('token', 'Token', 'password',
            row?.token_set ? 'Stored and never shown. Type to replace it; moving the server drops it.' : undefined)}
          {field('price_in', 'Price per million input tokens', 'number')}
          {field('price_out', 'Price per million output tokens', 'number')}
          <FormControlLabel label="Enabled" control={
            <Switch checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} />} />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="outlined" disabled={save.isPending || !f.name.trim() || !f.model.trim()}
          onClick={() => save.mutate()}>Save</Button>
      </DialogActions>
    </Dialog>
  )
}
