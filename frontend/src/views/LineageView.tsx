import { useMemo, useState } from 'react'
import {
  Alert, Box, Chip, Divider, Stack, TextField, Typography, alpha,
} from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { DataTable } from '../components/DataTable'
import type { ColumnDef } from '../lib/columns'
import {
  explorationApi,
  type Anchor,
  type Edge,
  type Node,
} from '../lib/exploration'
import { push } from '../lib/route'
import { neon, themed } from '../theme'

/** AI -> Lineage: the agent's own reasoning trail, made walkable.
 *
 *  Each row is one step the agent took -- a goal it set, an intent it
 *  opened, a fact it learned, a finding it raised -- and expanding it shows
 *  WHAT HAPPENED: who did it, how it came out, the typed edges to the steps
 *  around it, and clickable links out to the real records it touched (the
 *  finding, the ghost task that ran, the host). So a step is not a dead end:
 *  from "raised a finding on api.acme.example" you click straight to the
 *  finding, or to the task whose output proved it.
 *
 *  A real node-link canvas is a follow-up; this reuses DataTable's master-detail so it pulls
 *  in no graph lib. */

/** Human labels for the typed edges, so the detail reads as a sentence
 *  rather than a schema token. Unknown types fall back to themselves. */
const EDGE_LABEL: Record<string, { out: string; in: string }> = {
  spawns: { out: 'led to', in: 'came from' },
  derived_from: { out: 'derived', in: 'derived from' },
  yields: { out: 'yielded', in: 'yielded by' },
  proves: { out: 'proves', in: 'proved by' },
  refutes: { out: 'refutes', in: 'refuted by' },
}

const NODE_COLOR: Record<string, string> = themed(() => ({
  goal: neon.text,
  intent: neon.yellow,
  fact: neon.muted,
  finding: neon.green,
}))

function NodeTypeChip({ type }: { type: string }) {
  return (
    <Chip label={type} size="small"
      sx={{ height: 18, fontSize: 10, textTransform: 'uppercase',
            color: NODE_COLOR[type] ?? neon.text,
            borderColor: NODE_COLOR[type] ?? neon.text }}
      variant="outlined" />
  )
}

export function LineageView({ project, threads }: {
  project: string | null
  /** Only what these AI threads recorded. */
  threads?: number[]
}) {
  const [host, setHost] = useState('')
  const query = useQuery({
    queryKey: ['exploration-lineage', project, host, threads],
    queryFn: () => explorationApi.lineage(project as string, host || undefined, threads),
    enabled: !!project,
  })
  const nodes = useMemo<Node[]>(() => query.data?.nodes ?? [], [query.data])

  // Edges and anchors indexed by the node they hang off, plus title and
  // type maps so an edge can name its other end and show what kind it is.
  const { edgesBy, anchorsBy, titleOf, typeOf } = useMemo(() => {
    const edgesBy = new Map<number, Edge[]>()
    const anchorsBy = new Map<number, Anchor[]>()
    const titleOf = new Map<number, string>()
    const typeOf = new Map<number, string>()
    for (const n of nodes) {
      titleOf.set(n.id, n.title)
      typeOf.set(n.id, n.node_type)
    }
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
    return { edgesBy, anchorsBy, titleOf, typeOf }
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

  // A small uppercase section label, reused across the detail panel.
  const sectionLabel = (text: string) => (
    <Typography sx={{ fontSize: 10.5, color: neon.muted, mb: 0.5,
                      textTransform: 'uppercase', letterSpacing: 0.5 }}>
      {text}
    </Typography>
  )

  const renderDetail = (row: Node) => {
    const edges = edgesBy.get(row.id) ?? []
    const anchors = anchorsBy.get(row.id) ?? []
    // The distinct hosts this step touched, so a node anchored to the same
    // host twice is one chip, not two.
    const hosts = Array.from(
      new Set(anchors.map((a) => a.host).filter(Boolean)),
    ) as string[]
    // Everything with its own record that you can click through to.
    const hasLinks = !!row.vuln_id || !!row.task_id || hosts.length > 0

    return (
      <Box sx={{ p: 1.5 }}>
        {/* What happened: who ran this step and how it came out. The agent
            writes source/actor/outcome on every node; surfacing them is the
            difference between "a fact exists" and "the planner's portscan of
            api.acme.example came back with open ports". */}
        {sectionLabel('What happened')}
        <Stack direction="row" spacing={1} sx={{ mb: 1, flexWrap: 'wrap',
                                                 alignItems: 'center' }}>
          <NodeTypeChip type={row.node_type} />
          {row.outcome && (
            <Chip label={row.outcome} size="small" variant="outlined"
              sx={{ height: 18, fontSize: 10, color: neon.text,
                    borderColor: neon.muted }} />
          )}
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            {row.source ? <>by <b style={{ color: neon.text }}>{row.source}</b></> : null}
            {row.actor ? ` · ${row.actor}` : ''}
            {row.created_at
              ? ` · ${new Date(row.created_at).toLocaleString()}`
              : ''}
          </Typography>
        </Stack>
        {row.detail && (
          <Typography sx={{ fontSize: 12, color: neon.text, mb: 1 }}>
            {row.detail}
          </Typography>
        )}

        {/* Linked records: the real things this step touched, each a click
            away. This is the whole point of the walkable trail -- a finding
            node goes to the finding, a probe's fact goes to the ghost queue
            that ran it, every anchored host opens its target. */}
        {hasLinks && (
          <>
            <Divider sx={{ my: 1, borderColor: alpha(neon.muted, 0.25) }} />
            {sectionLabel('Linked records')}
            <Stack direction="row" spacing={0.75} sx={{ flexWrap: 'wrap',
                                                        gap: 0.75, mb: 1 }}>
              {row.vuln_id && project && (
                <Chip size="small" clickable label={`Finding #${row.vuln_id}`}
                  onClick={() => push({ view: 'vulns', project,
                                        finding: row.vuln_id as number })}
                  sx={{ height: 20, fontSize: 11, color: neon.green,
                        borderColor: neon.green }}
                  variant="outlined" />
              )}
              {row.task_id && project && (
                <Chip size="small" clickable label={`Task #${row.task_id}`}
                  onClick={() => push({ view: 'ghosts', project })}
                  sx={{ height: 20, fontSize: 11, color: neon.text,
                        borderColor: neon.muted }}
                  variant="outlined" />
              )}
              {hosts.map((h) => (
                <Chip key={h} size="small" clickable label={h}
                  onClick={() => project
                    && push({ view: 'targets', project, host: h })}
                  sx={{ height: 20, fontSize: 11, color: neon.text,
                        borderColor: neon.muted }}
                  variant="outlined" />
              ))}
            </Stack>
          </>
        )}

        {/* Steps around this one: the typed edges, read as a sentence. */}
        <Divider sx={{ my: 1, borderColor: alpha(neon.muted, 0.25) }} />
        {sectionLabel('Steps around this one')}
        {edges.length === 0 ? (
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            none — nothing is linked to this step yet.
          </Typography>
        ) : (
          <Stack spacing={0.25} sx={{ mb: anchors.some((a) => a.endpoint) ? 1 : 0 }}>
            {edges.map((e) => {
              const out = e.src_id === row.id
              const other = out ? e.dst_id : e.src_id
              const label = titleOf.get(other) ?? `#${other}`
              const otherType = typeOf.get(other)
              const verb = EDGE_LABEL[e.edge_type]
                ? (out ? EDGE_LABEL[e.edge_type].out : EDGE_LABEL[e.edge_type].in)
                : e.edge_type
              return (
                <Typography key={e.id} sx={{ fontSize: 12, color: neon.text }}>
                  {out ? '→' : '←'} <b>{verb}</b>{' '}
                  {otherType && (
                    <span style={{ color: NODE_COLOR[otherType] ?? neon.muted,
                                   textTransform: 'uppercase', fontSize: 10 }}>
                      {otherType}{' '}
                    </span>
                  )}
                  <span style={{ color: neon.muted }}>{label}</span>
                </Typography>
              )
            })}
          </Stack>
        )}

        {/* Endpoints and services the anchors name, when they carry one --
            a host chip above is the asset, this is the exact URL or port. */}
        {anchors.some((a) => a.endpoint || a.service_id) && (
          <Stack spacing={0.25} sx={{ mt: 1 }}>
            {anchors.filter((a) => a.endpoint || a.service_id).map((a) => (
              <Typography key={a.id} sx={{ fontSize: 11, color: neon.muted }}>
                {a.host ? <span style={{ color: neon.text }}>{a.host}</span> : null}
                {a.endpoint ? ` ${a.endpoint}` : ''}
                {a.service_id ? ` · service #${a.service_id}` : ''}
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
          Lineage is per engagement. Choose a project to walk the
          agent's trail — the goal → intent → fact → finding steps, how they
          link, and the findings, tasks and hosts each one touched.
        </Alert>
      ) : (
        <>
          <Stack direction="row" spacing={2}
            sx={{ px: 0.5, py: 1, flexShrink: 0, alignItems: 'center' }}>
            <TextField size="small" label="Host" value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="filter to one host's trail"
              sx={{ width: 280 }} />
            <Typography sx={{ fontSize: 12, color: neon.muted }}>
              Steps: <b style={{ color: neon.text }}>{nodes.length}</b>
              {query.data?.truncated ? ' (truncated)' : ''}
            </Typography>
          </Stack>
          <DataTable rows={nodes} columns={columns as ColumnDef[]}
            exportAll={query.data?.truncated ? async () => {
              throw new Error('This graph is cut off by the server: narrow it to one host or run, then export.')
            } : undefined}
            loading={query.isLoading} error={query.error}
            tableId="exploration-lineage" getRowId={(r: Node) => r.id}
            initialSort={{ field: 'created_at', sort: 'asc' }}
            renderDetail={(r) => renderDetail(r as Node)} />
        </>
      )}
    </Box>
  )
}
