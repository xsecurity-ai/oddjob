import { useMemo, useState } from 'react'
import {
  Alert, Box, Dialog, DialogContent, DialogTitle, MenuItem, Switch, TextField, Typography,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { NameCell, WrapCell } from '../components/NameCell'
import { req } from '../lib/api'
import type { ColumnDef } from '../lib/columns'
import { neon } from '../theme'

interface Arg { name: string; type: string; required: boolean; description: string }
type Kind = 'read' | 'create' | 'update' | 'delete'
interface ToolRow {
  name: string; title: string; summary: string; description: string; agent: boolean; writes: boolean
  kind: Kind; require_approval: boolean
  args: Arg[]; mcp: { name: string; description: string; args: Arg[] }[]
}

const KIND_COLOR: Record<Kind, string> = {
  read: neon.muted, create: neon.green, update: neon.orange, delete: neon.pink,
}

const who = (t: ToolRow) => [t.agent && 'agent', t.mcp.length > 0 && 'MCP']
  .filter(Boolean).join(' + ')

function Args({ title, args }: { title: string; args: Arg[] }) {
  return (
    <Box sx={{ mb: 2 }}>
      <Typography variant="subtitle2">{title}</Typography>
      {args.length === 0 && <Typography variant="body2">None.</Typography>}
      {args.map((a) => (
        <Box key={a.name} sx={{ py: 0.4 }}>
          <Typography variant="body2" sx={{ fontFamily: `'Share Tech Mono', monospace` }}>
            {a.name}{a.required ? ' *' : ''} <Box component="span"
              sx={{ color: neon.muted }}>{a.type}</Box>
          </Typography>
          {a.description && <Typography variant="caption">{a.description}</Typography>}
        </Box>
      ))}
    </Box>
  )
}

/** Every tool the built-in agent and the MCP server offer, and which of them
 *  wait for a person. A site admin changes that here. */
export function ToolsView() {
  const [surface, setSurface] = useState<'all' | 'agent' | 'mcp'>('all')
  const [kind, setKind] = useState<'all' | Kind>('all')
  const [approval, setApproval] = useState<'all' | 'yes' | 'no'>('all')
  const [open, setOpen] = useState<ToolRow | null>(null)
  const qc = useQueryClient()
  const list = useQuery({ queryKey: ['tools'],
    queryFn: () => req<{ items: ToolRow[]; can_edit: boolean }>('/api/tools') })
  const canEdit = list.data?.can_edit ?? false
  const { mutate: require, isPending, error: failed } = useMutation({
    mutationFn: (v: { name: string; on: boolean }) =>
      req(`/api/tools/${encodeURIComponent(v.name)}`, {
        method: 'PATCH', body: JSON.stringify({ require_approval: v.on }) }),
    onSettled: () => qc.invalidateQueries({ queryKey: ['tools'] }),
  })
  const rows = useMemo(() => (list.data?.items ?? [])
    .filter((t) => surface === 'all' || (surface === 'agent' ? t.agent : t.mcp.length > 0))
    .filter((t) => kind === 'all' || t.kind === kind)
    .filter((t) => approval === 'all' || t.require_approval === (approval === 'yes'))
    .map((t) => {
      // The agent's arguments where it has the tool; otherwise what MCP asks for.
      const args = t.agent ? t.args : t.mcp[0]?.args ?? []
      return { ...t, id: t.name, offered: who(t),
        approval: t.require_approval ? 'required' : '',
        mcpNames: t.mcp.map((m) => m.name).join(', '),
        arguments: args.map((a) => `${a.name}${a.required ? '*' : ''}`).join(', ') }
    }), [list.data, surface, kind, approval])
  const columns = useMemo<ColumnDef[]>(() => [
    { field: 'name', headerName: 'Tool', flex: 1, minWidth: 230,
      valueGetter: (_v, t) => t.title,
      filterValue: (t) => [t.title, t.name],
      renderCell: ({ row: t }) => (
        <NameCell name={t.title} id={t.name} onOpen={() => setOpen(t)} />
      ) },
    { field: 'description', headerName: 'What it does', flex: 2, minWidth: 320,
      valueGetter: (_v, t) => t.summary,
      // A search still reaches the model's own text, which the dialog shows.
      filterValue: (t) => [t.summary, t.description],
      renderCell: ({ value }) => <WrapCell text={value} /> },
    { field: 'offered', headerName: 'Offered to', width: 130 },
    { field: 'kind', headerName: 'Type', width: 90,
      renderCell: ({ row: t }) => (
        <Box component="span" sx={{ color: KIND_COLOR[t.kind as Kind] }}>{t.kind}</Box>
      ) },
    { field: 'approval', headerName: 'Require Approval', width: 200,
      renderCell: ({ row: t }) => (!t.writes ? '' : canEdit ? (
        <Switch size="small" checked={t.require_approval} disabled={isPending}
          slotProps={{ input: { 'aria-label': `Require Approval for ${t.name}` } }}
          onClick={(e) => e.stopPropagation()}
          onChange={(e) => require({ name: t.name, on: e.target.checked })} />
      ) : t.approval) },
    { field: 'arguments', headerName: 'Arguments (* required)', flex: 1, minWidth: 240 },
    { field: 'mcpNames', headerName: 'MCP name', width: 200 },
  ], [canEdit, isPending, require])

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0, display: 'flex',
               flexDirection: 'column' }}>
      {failed && <Alert severity="error">{failed.message}</Alert>}
      <Typography sx={{ fontSize: 12, color: neon.muted, px: 1.5, py: 1 }}>
        A tool with Require Approval waits for a person under AI, Waiting Approvals.
        Auto-approve on a chat, a project or an API key skips that, deletes and admin changes
        included.
      </Typography>
      <DataTable rows={rows} columns={columns} tableId="tools" siteWideExport
        loading={list.isLoading} error={list.error}
        initialSort={{ field: 'name', sort: 'asc' }}
        onRowClick={(t: ToolRow) => setOpen(t)} activeRowId={open?.name}
        extraActions={<>
          <TextField select size="small" label="Offered to" value={surface}
            onChange={(e) => setSurface(e.target.value as 'all' | 'agent' | 'mcp')}
            sx={{ minWidth: 140 }}>
            <MenuItem value="all">Anyone</MenuItem>
            <MenuItem value="agent">The agent</MenuItem>
            <MenuItem value="mcp">MCP clients</MenuItem>
          </TextField>
          <TextField select size="small" label="Type" value={kind}
            onChange={(e) => setKind(e.target.value as 'all' | Kind)} sx={{ minWidth: 110 }}>
            {['all', 'read', 'create', 'update', 'delete'].map((k) => (
              <MenuItem key={k} value={k}>{k}</MenuItem>
            ))}
          </TextField>
          <TextField select size="small" label="Approval" value={approval}
            onChange={(e) => setApproval(e.target.value as 'all' | 'yes' | 'no')}
            sx={{ minWidth: 130 }}>
            <MenuItem value="all">all</MenuItem>
            <MenuItem value="yes">required</MenuItem>
            <MenuItem value="no">not required</MenuItem>
          </TextField>
        </>} />
      <Dialog open={!!open} onClose={() => setOpen(null)} fullWidth maxWidth="md">
        <DialogTitle>
          {open?.title}
          <Typography variant="caption" component="div"
            sx={{ color: neon.muted, fontFamily: `'Share Tech Mono', monospace` }}>
            {open?.name}
          </Typography>
        </DialogTitle>
        <DialogContent>
          <Typography sx={{ mb: 2 }}>{open?.summary}</Typography>
          <Typography variant="subtitle2">Instructions to the model</Typography>
          <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap', mb: 2 }}>
            {open?.description}
          </Typography>
          {open?.agent && <Args title="Arguments for the agent" args={open.args} />}
          {open?.mcp.map((m) => (
            <Box key={m.name}>
              {/* Its own contract: what it asks for can differ from the agent's. */}
              {open.agent && (
                <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap', mb: 1 }}>
                  {m.description}
                </Typography>
              )}
              <Args title={`Arguments over MCP, as ${m.name}`} args={m.args} />
            </Box>
          ))}
        </DialogContent>
      </Dialog>
    </Box>
  )
}
