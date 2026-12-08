import { useState } from 'react'
import {
  Box, Button, ButtonBase, Popover, Stack, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import EditIcon from '@mui/icons-material/EditOutlined'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type TargetColors } from '../lib/api'
import { neon } from '../theme'

/* --------------------------------------------------------------------------
   Operator colour tags on targets.

   A dot next to each row's checkbox: click it, pick one of sixteen. What
   a colour MEANS is the engagement's legend, shown across the top of the
   grid and editable in place -- red for "hacked", green for "nothing
   found", whatever the team decides. With rows selected, picking a colour
   on one of them colours the whole selection, the way the other bulk
   actions on this grid work.
   -------------------------------------------------------------------------- */

export function useTargetColors(project: string | null) {
  return useQuery({
    queryKey: ['target-colors', project],
    queryFn: () => api.targetColors(project!),
    enabled: !!project,
    staleTime: 60_000,
  })
}

const hexOf = (c: TargetColors | undefined, key: string | null | undefined) =>
  (key && c?.palette.find((p) => p.key === key)?.hex) || null

/** The sixteen swatches, plus "none". */
function Swatches({ colors, current, onPick }: {
  colors: TargetColors
  current: string | null | undefined
  onPick: (key: string | null) => void
}) {
  return (
    <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(4, 26px)', gap: 0.75 }}>
      {colors.palette.map((p) => (
        <Tooltip key={p.key} placement="top" enterDelay={150}
          title={colors.legend[p.key] ? `${colors.legend[p.key]} (${p.key})` : p.key}>
          <ButtonBase onClick={() => onPick(p.key)} aria-label={p.key}
            sx={{ width: 26, height: 26, borderRadius: '50%', bgcolor: p.hex,
                  outline: current === p.key ? `2px solid ${neon.text ?? '#fff'}` : 'none',
                  outlineOffset: 2 }} />
        </Tooltip>
      ))}
      <Tooltip title="No colour" placement="top" enterDelay={150}>
        <ButtonBase onClick={() => onPick(null)} aria-label="no colour"
          sx={{ gridColumn: 'span 4', height: 24, borderRadius: 1, fontSize: 11,
                color: neon.muted, border: `1px dashed ${alpha(neon.muted, 0.6)}` }}>
          none
        </ButtonBase>
      </Tooltip>
    </Box>
  )
}

/** The dot in each row. */
export function TargetColorCell({ project, id, color, selected, canWrite }: {
  project: string | null
  id: number
  color: string | null | undefined
  /** The grid's current selection. A pick on a selected row colours them all. */
  selected: number[]
  canWrite: boolean
}) {
  const qc = useQueryClient()
  const colors = useTargetColors(project)
  const [anchor, setAnchor] = useState<HTMLElement | null>(null)
  const apply = useMutation({
    mutationFn: (key: string | null) => {
      const ids = selected.includes(id) && selected.length > 1 ? selected : [id]
      return api.applyTargetColor(project!, ids, key)
    },
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['targets'] }) },
  })
  const hex = hexOf(colors.data, color)
  const label = color ? (colors.data?.legend[color] ?? color) : 'No colour'
  const many = selected.includes(id) && selected.length > 1
  return (
    <>
      <Tooltip title={canWrite ? `${label} — click to change` : label}
        placement="right" enterDelay={300}>
        <ButtonBase
          disabled={!canWrite || !project}
          onClick={(e) => { e.stopPropagation(); setAnchor(e.currentTarget) }}
          aria-label="target colour"
          sx={{ width: 14, height: 14, borderRadius: '50%',
                bgcolor: hex ?? 'transparent',
                border: hex ? 'none' : `1px dashed ${alpha(neon.muted, 0.55)}`,
                opacity: apply.isPending ? 0.4 : 1 }} />
      </Tooltip>
      <Popover open={!!anchor} anchorEl={anchor} onClose={() => setAnchor(null)}
        onClick={(e) => e.stopPropagation()}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'left' }}
        slotProps={{ paper: { sx: { p: 1.25, bgcolor: neon.paper,
                                    border: `1px solid ${alpha(neon.purple, 0.35)}` } } }}>
        {many && (
          <Typography sx={{ fontSize: 11, color: neon.muted, mb: 1 }}>
            Colours all {selected.length} selected
          </Typography>
        )}
        {colors.data && (
          <Swatches colors={colors.data} current={color}
            onPick={(k) => { setAnchor(null); apply.mutate(k) }} />
        )}
      </Popover>
    </>
  )
}

/** The legend across the top of the grid, editable in place. */
export function TargetColorLegend({ project, canWrite, active, onFilter }: {
  project: string | null
  canWrite: boolean
  /** The colour the grid is filtered to, if any. */
  active?: string | null
  /** Click a legend entry to show only that colour; again to clear. */
  onFilter?: (key: string | null) => void
}) {
  const qc = useQueryClient()
  const colors = useTargetColors(project)
  const [editing, setEditing] = useState<HTMLElement | null>(null)
  const [draft, setDraft] = useState<Record<string, string>>({})
  const save = useMutation({
    mutationFn: (legend: Record<string, string>) =>
      api.setTargetColorLegend(project!, legend),
    onSuccess: (r) => { qc.setQueryData(['target-colors', project], r); setEditing(null) },
  })
  if (!project || !colors.data) return null
  const { palette, legend } = colors.data
  const named = palette.filter((p) => legend[p.key])
  return (
    <Stack direction="row" spacing={1.25}
      sx={{ alignItems: 'center', px: 2, py: 0.6, flexWrap: 'wrap', rowGap: 0.5,
            borderBottom: `1px solid ${alpha(neon.purple, 0.15)}` }}>
      <Typography sx={{ fontSize: 11, color: neon.muted }}>Colours</Typography>
      {named.length === 0 && (
        <Typography sx={{ fontSize: 11, color: alpha(neon.muted, 0.7), fontStyle: 'italic' }}>
          {canWrite ? 'none named yet — edit to say what each colour means'
                    : 'none named yet'}
        </Typography>
      )}
      {named.map((p) => (
        <ButtonBase key={p.key} onClick={() => onFilter?.(active === p.key ? null : p.key)}
          sx={{ display: 'flex', alignItems: 'center', gap: 0.6, px: 0.75, py: 0.2,
                borderRadius: 1, fontSize: 11.5,
                bgcolor: active === p.key ? alpha(p.hex, 0.18) : 'transparent',
                border: `1px solid ${active === p.key ? alpha(p.hex, 0.6) : 'transparent'}` }}>
          <Box sx={{ width: 10, height: 10, borderRadius: '50%', bgcolor: p.hex }} />
          {legend[p.key]}
        </ButtonBase>
      ))}
      {canWrite && (
        <Button size="small" startIcon={<EditIcon sx={{ fontSize: 14 }} />}
          onClick={(e) => { setDraft({ ...legend }); setEditing(e.currentTarget) }}
          sx={{ fontSize: 11, color: neon.muted, textTransform: 'none', minWidth: 0 }}>
          Edit legend
        </Button>
      )}
      <Popover open={!!editing} anchorEl={editing} onClose={() => setEditing(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'left' }}
        slotProps={{ paper: { sx: { p: 1.5, bgcolor: neon.paper, width: 360,
                                    border: `1px solid ${alpha(neon.purple, 0.35)}` } } }}>
        <Typography sx={{ fontSize: 12, mb: 1 }}>
          What each colour means on {project}. Leave a colour blank to hide it.
        </Typography>
        <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 0.75,
                   maxHeight: 360, overflowY: 'auto', pr: 0.5 }}>
          {palette.map((p) => (
            <Stack key={p.key} direction="row" spacing={0.75} sx={{ alignItems: 'center' }}>
              <Box sx={{ width: 12, height: 12, borderRadius: '50%', bgcolor: p.hex,
                         flexShrink: 0 }} />
              <TextField size="small" variant="standard" placeholder={p.key}
                value={draft[p.key] ?? ''}
                slotProps={{ htmlInput: { maxLength: 40, style: { fontSize: 12 } } }}
                onChange={(e) => setDraft({ ...draft, [p.key]: e.target.value })} />
            </Stack>
          ))}
        </Box>
        <Stack direction="row" spacing={1} sx={{ justifyContent: 'flex-end', mt: 1.25 }}>
          {save.isError && (
            <Typography sx={{ fontSize: 11, color: neon.red, flex: 1 }}>
              {(save.error as Error).message}
            </Typography>
          )}
          <Button size="small" onClick={() => setEditing(null)}
            sx={{ color: neon.muted, textTransform: 'none' }}>Cancel</Button>
          <Button size="small" variant="outlined" disabled={save.isPending}
            onClick={() => save.mutate(draft)}
            sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.5), textTransform: 'none' }}>
            Save
          </Button>
        </Stack>
      </Popover>
    </Stack>
  )
}
