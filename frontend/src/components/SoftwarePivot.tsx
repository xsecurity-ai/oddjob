import { useMemo, useState } from 'react'
import { Box, Button, Typography } from '@mui/material'
import { DataTable } from './DataTable'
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

/** A deployment line inside an expanded group: the inverse axis's value, its
 *  confidence, and a jump to that deployment's Intel. */
function MemberLine({ m, show, onIntel }: {
  m: SoftwareDeploymentRow; show: 'target' | 'software'; onIntel: (id: string) => void
}) {
  return (
    <Box sx={{ display: 'flex', gap: 1, fontSize: 12.5, py: 0.25, alignItems: 'baseline' }}>
      <Box sx={{ ...cell, width: 360, flex: '0 0 auto' }}
        title={show === 'target' ? m.target : `${m.software} ${m.version}`}>
        {show === 'target' ? m.target : <>{m.software} <Box component="span" color="text.secondary">{m.version}</Box></>}
      </Box>
      <Box sx={{ ...cell, width: 130, flex: '0 0 auto', color: 'text.secondary' }}
        title={m.reported_version ? `Reported as ${m.reported_version}` : 'No reported version'}>
        {m.reported_version ?? '—'}
      </Box>
      <Box sx={{ width: 70, flex: '0 0 auto', color: 'text.secondary', fontVariantNumeric: 'tabular-nums' }}
        title={m.confidence === null ? 'Not assessed by an agent'
          : `Agent-written confidence${m.confidence_by ? ` · ${m.confidence_by}` : ''}`}>
        {confidenceLabel(m.confidence)}
      </Box>
      <Box sx={{ flex: 1 }} />
      <Button size="small" sx={intelBtn} onClick={() => onIntel(m.id)}
        title="Open this deployment's research Intel">Intel</Button>
    </Box>
  )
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
        {members.map(m => <MemberLine key={m.id} m={m} show={show} onIntel={onIntel} />)}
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
