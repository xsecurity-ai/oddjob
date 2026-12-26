import { useMemo, useState } from 'react'
import {
  Box, Dialog, DialogContent, DialogTitle, MenuItem, TextField, Typography,
} from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import { NameCell, WrapCell } from '../components/NameCell'
import { req } from '../lib/api'
import type { ColumnDef } from '../lib/columns'
import { neon } from '../theme'

interface Arg { name: string; type: string; required: boolean; description: string }
interface ToolRow {
  name: string; title: string; summary: string; description: string; agent: boolean; writes: boolean
  args: Arg[]; mcp: { name: string; description: string; args: Arg[] }[]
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

/** Every tool the built-in agent and the MCP server offer. Read only. */
export function ToolsView() {
  const [surface, setSurface] = useState<'all' | 'agent' | 'mcp'>('all')
  const [open, setOpen] = useState<ToolRow | null>(null)
  const list = useQuery({ queryKey: ['tools'],
    queryFn: () => req<{ items: ToolRow[] }>('/api/tools') })
  const rows = useMemo(() => (list.data?.items ?? [])
    .filter((t) => surface === 'all' || (surface === 'agent' ? t.agent : t.mcp.length > 0))
    .map((t) => {
      // The agent's arguments where it has the tool; otherwise what MCP asks for.
      const args = t.agent ? t.args : t.mcp[0]?.args ?? []
      return { ...t, id: t.name, offered: who(t), access: t.writes ? 'writes' : 'reads',
        mcpNames: t.mcp.map((m) => m.name).join(', '),
        arguments: args.map((a) => `${a.name}${a.required ? '*' : ''}`).join(', ') }
    }), [list.data, surface])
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
    { field: 'access', headerName: 'Access', width: 100,
      renderCell: ({ row: t }) => (
        <Box component="span" sx={{ color: t.writes ? neon.orange : neon.muted }}>
          {t.access}
        </Box>
      ) },
    { field: 'arguments', headerName: 'Arguments (* required)', flex: 1, minWidth: 240 },
    { field: 'mcpNames', headerName: 'MCP name', width: 200 },
  ], [])

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0, display: 'flex',
               flexDirection: 'column' }}>
      <DataTable rows={rows} columns={columns} tableId="tools" siteWideExport
        loading={list.isLoading} error={list.error}
        initialSort={{ field: 'name', sort: 'asc' }}
        onRowClick={(t: ToolRow) => setOpen(t)} activeRowId={open?.name}
        extraActions={
          <TextField select size="small" label="Offered to" value={surface}
            onChange={(e) => setSurface(e.target.value as 'all' | 'agent' | 'mcp')}
            sx={{ minWidth: 140 }}>
            <MenuItem value="all">Anyone</MenuItem>
            <MenuItem value="agent">The agent</MenuItem>
            <MenuItem value="mcp">MCP clients</MenuItem>
          </TextField>
        } />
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
