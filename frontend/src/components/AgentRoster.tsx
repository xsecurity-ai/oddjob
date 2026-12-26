import { useMemo } from 'react'
import { Box, Typography } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from './DataTable'
import { WrapCell } from './NameCell'
import { req } from '../lib/api'
import type { ColumnDef } from '../lib/columns'
import { neon } from '../theme'

interface AgentRow {
  key: string; title: string; role: string; where: string
  enabled: boolean | null; why_off: string; setting: string | null
  provider: string | null; model: string | null; limits: string[]; tools: number; skills: number
  usage: { calls: number; tokens: number; last: string | null } | null
}

/** The AI that works here: what each one is for, its model, how far it may go
 *  and, for a site admin, what it used lately. */
export function AgentRoster({ siteAdmin }: { siteAdmin: boolean }) {
  const list = useQuery({ queryKey: ['tools', 'agents'],
    queryFn: () => req<{ items: AgentRow[]; days: number }>('/api/tools/agents') })
  const days = list.data?.days ?? 30
  const rows = useMemo(() => (list.data?.items ?? []).map((a) => ({
    ...a, id: a.key,
    state: a.enabled === null ? '' : a.enabled ? 'on' : a.why_off,
    uses: a.model ? `${a.model} (${a.provider})` : '',
    limit: a.limits.join('; '),
    calls: a.usage?.calls ?? null, tokens: a.usage?.tokens ?? null,
    last: a.usage?.last ?? null,
  })), [list.data])
  const columns = useMemo<ColumnDef[]>(() => [
    { field: 'title', headerName: 'Agent', width: 210 },
    { field: 'role', headerName: 'What it does', flex: 2, minWidth: 280,
      renderCell: ({ value }) => <WrapCell text={value} /> },
    { field: 'state', headerName: 'State', width: 140,
      renderCell: ({ row: a }) => (
        <Box component="span" sx={{ color: a.enabled ? neon.green : neon.muted }}>
          {a.state}
        </Box>
      ) },
    { field: 'uses', headerName: 'Model', width: 220,
      renderCell: ({ value }) => <WrapCell text={value} /> },
    { field: 'limit', headerName: 'Limits', flex: 1, minWidth: 240,
      renderCell: ({ value }) => <WrapCell text={value} /> },
    { field: 'tools', headerName: 'Tools', width: 90, type: 'number' as const },
    { field: 'skills', headerName: 'Skills', width: 90, type: 'number' as const },
    ...(siteAdmin ? [
      { field: 'calls', headerName: `Model calls, ${days} days`, width: 210,
        type: 'number' as const },
      { field: 'tokens', headerName: `Tokens, ${days} days`, width: 170,
        type: 'number' as const },
      { field: 'last', headerName: 'Last call', width: 180,
        renderCell: ({ value }: { value?: string | null }) =>
          (value ? new Date(value).toLocaleString() : '') },
    ] : []),
    { field: 'where', headerName: 'Set in', width: 220,
      renderCell: ({ value }) => <WrapCell text={value} /> },
  ], [siteAdmin, days])
  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0, display: 'flex',
               flexDirection: 'column' }}>
      <Typography sx={{ fontSize: 12, color: neon.muted, px: 1.5, py: 1 }}>
        The site's model is shown. A project can use its own, also where the site has none. Agents without tools are sent
        text and answer with text.
      </Typography>
      <DataTable rows={rows} columns={columns} tableId="agents" siteWideExport
        loading={list.isLoading} error={list.error} />
    </Box>
  )
}
