import { useMemo, useState } from 'react'
import { Box, Button, Typography } from '@mui/material'
import { DataTable } from './DataTable'
import { SubTable, type SubColumn } from './SubTable'
import type { ColumnDef } from '../lib/columns'
import type { SoftwareDeploymentRow } from '../lib/software'

const cell = { minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } as const
const intelBtn = { py: 0, minWidth: 0, textTransform: 'none' } as const

/** One side of the pivot: a unique software+version, or a target, with the
 *  deployment rows that fall under it. */
interface Group {
  id: string
  /** The grouped-on value(s), already split for the columns. */
  software: string
  version: string
  target: string
  /** Every deployment row in this group. One target (or one software+version)
   *  can appear more than once -- different endpoints or ports -- so the
   *  headline count is of DISTINCT members on the other axis, not of rows. */
  members: SoftwareDeploymentRow[]
  distinct: number
}

function confidenceLabel(c: number | null): string {
  return c === null ? '—' : `${c}%`
}

/** The columns of an expanded group: the inverse axis's value, its
 *  confidence, and a jump to that deployment's Intel. */
function memberColumns(show: 'target' | 'software', onIntel: (id: string) => void): SubColumn<SoftwareDeploymentRow>[] {
  return [
    ...(show === 'target'
      ? [{ key: 'target', header: 'Target', grow: true, value: (m: SoftwareDeploymentRow) => m.target,
           render: (m: SoftwareDeploymentRow) => <span title={m.target}>{m.target}</span> }]
      : [{ key: 'software', header: 'Software', grow: true, value: (m: SoftwareDeploymentRow) => m.software,
           render: (m: SoftwareDeploymentRow) => <span title={m.software}>{m.software}</span> },
         { key: 'version', header: 'Version', width: 120, value: (m: SoftwareDeploymentRow) => m.version,
           render: (m: SoftwareDeploymentRow) => m.version }]),
    { key: 'reported', header: 'Reported as', width: 150, value: (m) => m.reported_version ?? '',
      render: (m) => m.reported_version ?? '—' },
    { key: 'confidence', header: 'Confidence', width: 110, align: 'right', value: (m) => m.confidence ?? -1,
      render: (m) => <span title={m.confidence === null ? 'Not assessed by an agent'
        : `Agent-written confidence${m.confidence_by ? ` · ${m.confidence_by}` : ''}`}>{confidenceLabel(m.confidence)}</span> },
    { key: 'intel', header: '', width: 70, align: 'right',
      render: (m) => <Button size="small" sx={intelBtn} onClick={() => onIntel(m.id)}
        title="Open this deployment's research Intel">Intel</Button> },
  ]
}

/** Known Software pivoted one way or its inverse.
 *
 *  `version`: one row per unique software + version, expanding to the targets
 *  that have it. `target`: one row per target, expanding to the software it
 *  runs. Both are built from the same deployment inventory -- the two tabs are
 *  the same facts read along different axes. */
export function SoftwarePivot({ axis, rows, loading, error, onIntel, note }: {
  axis: 'version' | 'target'
  rows: SoftwareDeploymentRow[]
  loading: boolean
  error: Error | null
  onIntel: (deploymentRowId: string) => void
  note?: string
}) {
  const [open, setOpen] = useState<string | null>(null)
  const groups = useMemo<Group[]>(() => {
    const by = new Map<string, Group>()
    for (const r of rows) {
      // NUL joins the key parts so a product or target that itself contains the
      // separator cannot collide two distinct groups into one.
      const key = axis === 'version' ? `${r.software}\u0000${r.version}` : r.target
      let g = by.get(key)
      if (!g) {
        g = { id: `${axis}:${key}`, software: r.software, version: r.version,
              target: r.target, members: [], distinct: 0 }
        by.set(key, g)
      }
      g.members.push(r)
    }
    for (const g of by.values()) {
      // The headline count is of the OTHER axis, de-duplicated: targets that
      // have this version, or the distinct software+version on this target.
      const seen = new Set(g.members.map(m =>
        axis === 'version' ? m.target : `${m.software}\u0000${m.version}`))
      g.distinct = seen.size
    }
    return [...by.values()]
  }, [rows, axis])

  const columns = useMemo<ColumnDef<Group>[]>(() => axis === 'version' ? [
    { field: 'software', headerName: 'Software', width: 220,
      renderCell: p => <Box component="span" sx={cell} title={p.row.software}>{p.row.software}</Box> },
    { field: 'version', headerName: 'Version', width: 180,
      renderCell: p => <Box component="span" sx={{ ...cell, color: p.row.version ? 'text.primary' : 'text.secondary' }}
        title={p.row.version || 'no version recorded'}>{p.row.version || 'unknown'}</Box> },
    { field: 'distinct', headerName: 'Targets', width: 110, type: 'number',
      renderCell: p => <Box component="span" sx={{ fontVariantNumeric: 'tabular-nums' }}
        title={[...new Set(p.row.members.map(m => m.target))].join('\n')}>{p.row.distinct}</Box> },
    { field: 'deployments', headerName: 'Deployments', width: 130, type: 'number', sortable: true,
      valueGetter: (_v, row) => row.members.length,
      renderCell: p => <Box component="span" sx={{ color: 'text.secondary', fontVariantNumeric: 'tabular-nums' }}
        title="Deployment records in this group; a target can appear more than once">{p.row.members.length}</Box> },
  ] : [
    { field: 'target', headerName: 'Target', flex: 1, minWidth: 260,
      renderCell: p => <Box component="span" sx={cell} title={p.row.target}>{p.row.target}</Box> },
    { field: 'distinct', headerName: 'Software', width: 120, type: 'number',
      renderCell: p => <Box component="span" sx={{ fontVariantNumeric: 'tabular-nums' }}
        title={[...new Set(p.row.members.map(m => `${m.software} ${m.version}`))].join('\n')}>{p.row.distinct}</Box> },
    { field: 'deployments', headerName: 'Deployments', width: 130, type: 'number', sortable: true,
      valueGetter: (_v, row) => row.members.length,
      renderCell: p => <Box component="span" sx={{ color: 'text.secondary', fontVariantNumeric: 'tabular-nums' }}
        title="Deployment records on this target; one product can appear more than once">{p.row.members.length}</Box> },
  ], [axis])

  const detail = (g: Group) => {
    const show = axis === 'version' ? 'target' as const : 'software' as const
    const members = [...g.members].sort((a, b) =>
      (show === 'target' ? a.target.localeCompare(b.target)
        : `${a.software} ${a.version}`.localeCompare(`${b.software} ${b.version}`)))
    return (
      <Box sx={{ px: 2, py: 1.5 }}>
        <Typography variant="caption" color="text.secondary">
          {axis === 'version'
            ? `${g.distinct} target(s) run ${g.software} ${g.version || 'unknown'}`
            : `${g.distinct} product version(s) on ${g.target}`}
        </Typography>
        <SubTable label={show === 'target' ? 'Targets' : 'Software'} rows={members}
          columns={memberColumns(show, onIntel)} rowKey={m => m.id} />
      </Box>
    )
  }

  return (
    <Box sx={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
      <DataTable rows={groups} columns={columns as ColumnDef[]}
        loading={loading} error={error} tableId={`software-by-${axis}`}
        initialSort={axis === 'version'
          ? { field: 'software', sort: 'asc' } : { field: 'distinct', sort: 'desc' }}
        expanded={open} onExpand={setOpen} renderDetail={(row: Group) => detail(row)}
        note={note} />
    </Box>
  )
}
