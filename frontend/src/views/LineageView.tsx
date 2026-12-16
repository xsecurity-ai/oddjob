import { useMemo, useState } from 'react'
import { Alert, Box, Chip, Stack, TextField, Typography } from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import type { ColumnDef } from '../lib/columns'
import {
  explorationApi,
  type Anchor,
  type Edge,
  type Node,
} from '../lib/exploration'
import { neon } from '../theme'

/** The lean graph view: the exploration lineage as a table of nodes, each
 *  expandable to the typed edges and anchored assets around it. A real
 *  node-link canvas is a follow-up; this reuses DataTable's master-detail
 *  so it pulls in no graph lib. */

const NODE_COLOR: Record<string, string> = {
  goal: neon.text,
  intent: neon.yellow,
  fact: neon.muted,
  finding: neon.green,
}

function NodeTypeChip({ type }: { type: string }) {
  return (
    <Chip label={type} size="small"
      sx={{ height: 18, fontSize: 10, textTransform: 'uppercase',
            color: NODE_COLOR[type] ?? neon.text,
            borderColor: NODE_COLOR[type] ?? neon.text }}
      variant="outlined" />
  )
}

export function LineageView({ project }: { project: string | null }) {
  const [host, setHost] = useState('')
  const query = useQuery({
    queryKey: ['exploration-lineage', project, host],
    queryFn: () => explorationApi.lineage(project as string, host || undefined),
    enabled: !!project,
  })
  const nodes = useMemo<Node[]>(() => query.data?.nodes ?? [], [query.data])

  // Edges and anchors indexed by the node they hang off, plus a title
  // map so an edge can name its other end.
  const { edgesBy, anchorsBy, titleOf } = useMemo(() => {
    const edgesBy = new Map<number, Edge[]>()
    const anchorsBy = new Map<number, Anchor[]>()
    const titleOf = new Map<number, string>()
    for (const n of nodes) titleOf.set(n.id, n.title)
    for (const e of query.data?.edges ?? []) {
      for (const k of [e.src_id, e.dst_id]) {
        const arr = edgesBy.get(k) ?? []
        arr.push(e)
        edgesBy.set(k, arr)
      }
    }
    for (const a of query.data?.anchors ?? []) {
      const arr = anchorsBy.get(a.node_id) ?? []
      arr.push(a)
      anchorsBy.set(a.node_id, arr)
    }
    return { edgesBy, anchorsBy, titleOf }
  }, [nodes, query.data])

  const hostOf = (n: Node): string => {
    const a = anchorsBy.get(n.id)
    return a && a.length ? (a[0].host ?? '') : ''
  }

  const columns: ColumnDef<Node>[] = [
    { field: 'node_type', headerName: 'Type', width: 110,
      renderCell: (p) => <NodeTypeChip type={(p.row as Node).node_type} /> },
    { field: 'title', headerName: 'Step', flex: 1, minWidth: 260 },
    { field: 'outcome', headerName: 'Outcome', width: 130,
      renderCell: (p) => (p.row as Node).outcome ?? '—' },
    { field: 'host', headerName: 'Asset', width: 200,
      valueGetter: (_v, row) => hostOf(row as Node),
      renderCell: (p) => hostOf(p.row as Node) || '—' },
    { field: 'created_at', headerName: 'When', width: 190,
      renderCell: (p) => {
        const v = (p.row as Node).created_at
        return v ? new Date(v).toLocaleString() : '—'
      } },
  ]

  const renderDetail = (row: Node) => {
    const edges = edgesBy.get(row.id) ?? []
    const anchors = anchorsBy.get(row.id) ?? []
    return (
      <Box sx={{ p: 1.5 }}>
        {row.detail && (
          <Typography sx={{ fontSize: 12, color: neon.muted, mb: 1 }}>
            {row.detail}
          </Typography>
        )}
        <Typography sx={{ fontSize: 11, color: neon.muted, mb: 0.5 }}>
          Edges
        </Typography>
        {edges.length === 0 ? (
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            none — nothing is linked to this step yet.
          </Typography>
        ) : (
          <Stack spacing={0.25} sx={{ mb: 1 }}>
            {edges.map((e) => {
              const out = e.src_id === row.id
              const other = out ? e.dst_id : e.src_id
              const label = titleOf.get(other) ?? `#${other}`
              return (
                <Typography key={e.id} sx={{ fontSize: 12, color: neon.text }}>
                  {out ? '→' : '←'} <b>{e.edge_type}</b>{' '}
                  <span style={{ color: neon.muted }}>{label}</span>
                </Typography>
              )
            })}
          </Stack>
        )}
        <Typography sx={{ fontSize: 11, color: neon.muted, mb: 0.5 }}>
          Anchors
        </Typography>
        {anchors.length === 0 ? (
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            none
          </Typography>
        ) : (
          <Stack spacing={0.25}>
            {anchors.map((a) => (
              <Typography key={a.id} sx={{ fontSize: 12, color: neon.text }}>
                {a.host ?? `target ${a.target_id}`}
                {a.endpoint ? (
                  <span style={{ color: neon.muted }}> {a.endpoint}</span>
                ) : null}
              </Typography>
            ))}
          </Stack>
        )}
      </Box>
    )
  }

  return (
    <Box sx={{ height: '100%', flex: 1, minHeight: 0, minWidth: 0,
               display: 'flex', flexDirection: 'column' }}>
      {!project ? (
        <Alert severity="info">
          The exploration lineage is per engagement. Choose a project to see
          the goal → intent → fact → finding steps and how they link.
        </Alert>
      ) : (
        <>
          <Stack direction="row" spacing={2}
            sx={{ px: 0.5, py: 1, flexShrink: 0, alignItems: 'center' }}>
            <TextField size="small" label="Host" value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="filter to one host's graph"
              sx={{ width: 280 }} />
            <Typography sx={{ fontSize: 12, color: neon.muted }}>
              Nodes: <b style={{ color: neon.text }}>{nodes.length}</b>
              {query.data?.truncated ? ' (truncated)' : ''}
            </Typography>
          </Stack>
          <DataTable rows={nodes} columns={columns as ColumnDef[]}
            loading={query.isLoading} error={query.error}
            tableId="exploration-lineage" getRowId={(r: Node) => r.id}
            initialSort={{ field: 'created_at', sort: 'asc' }}
            renderDetail={(r) => renderDetail(r as Node)} />
        </>
      )}
    </Box>
  )
}
