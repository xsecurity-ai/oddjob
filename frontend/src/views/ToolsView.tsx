import { useState } from 'react'
import {
  Alert, Box, Chip, CircularProgress, Dialog, DialogContent, DialogTitle, List, ListItemButton, ListItemText,
  MenuItem, Stack, TextField, Typography,
} from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { req } from '../lib/api'
import { neon } from '../theme'

interface Arg { name: string; type: string; required: boolean; description: string }
interface ToolRow {
  name: string; description: string; agent: boolean; writes: boolean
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
  const [q, setQ] = useState('')
  const [surface, setSurface] = useState<'all' | 'agent' | 'mcp'>('all')
  const [open, setOpen] = useState<ToolRow | null>(null)
  const list = useQuery({ queryKey: ['tools'],
    queryFn: () => req<{ items: ToolRow[] }>('/api/tools') })
  const items = list.data?.items ?? []
  const term = q.trim().toLowerCase()
  const shown = items.filter((t) =>
    (surface === 'all' || (surface === 'agent' ? t.agent : t.mcp.length > 0))
    && `${t.name} ${t.mcp.map((m) => m.name).join(' ')} ${t.description}`.toLowerCase().includes(term))

  return (
    <Stack sx={{ flex: 1, minHeight: 0 }}>
      <Stack direction="row" spacing={1} useFlexGap
        sx={{ p: 1.5, flexWrap: 'wrap', alignItems: 'center' }}>
        <TextField size="small" placeholder="Search tools" value={q}
          onChange={(e) => setQ(e.target.value)} sx={{ minWidth: 240 }} />
        <TextField select size="small" label="Offered to" value={surface}
          onChange={(e) => setSurface(e.target.value as 'all' | 'agent' | 'mcp')}
          sx={{ minWidth: 140 }}>
          <MenuItem value="all">Anyone</MenuItem>
          <MenuItem value="agent">The agent</MenuItem>
          <MenuItem value="mcp">MCP clients</MenuItem>
        </TextField>
        {list.data && <Chip variant="outlined" label={`${shown.length} of ${items.length}`} />}
      </Stack>
      {list.isPending && <CircularProgress size={22} sx={{ m: 2 }} />}
      {list.isError && (
        <Alert severity="error" sx={{ mx: 1.5 }}>
          Could not load the tools: {list.error.message}
        </Alert>
      )}
      <List dense sx={{ flex: 1, minHeight: 0, overflow: 'auto', px: 1 }} aria-label="Tools">
        {shown.map((t) => (
          <ListItemButton key={t.name} onClick={() => setOpen(t)} sx={{ gap: 1 }}>
            <ListItemText primary={t.name} secondary={t.description}
              slotProps={{ primary: { sx: { fontFamily: `'Share Tech Mono', monospace` } },
                           secondary: { noWrap: true } }} />
            {t.writes && <Chip size="small" variant="outlined" label="writes"
              sx={{ color: neon.orange }} />}
            <Chip size="small" variant="outlined" label={who(t)} />
          </ListItemButton>
        ))}
      </List>
      <Dialog open={!!open} onClose={() => setOpen(null)} fullWidth maxWidth="md">
        <DialogTitle>{open?.name}</DialogTitle>
        <DialogContent>
          <Typography sx={{ whiteSpace: 'pre-wrap', mb: 2 }}>{open?.description}</Typography>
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
    </Stack>
  )
}
