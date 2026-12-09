/**
 * Tags on the Targets grid: the chips a row shows, and the dialog that
 * adds or removes them for one row or a selection.
 *
 * Tags live on the backend `tags` table (app/tags.py), not on the target
 * row, so the grid fetches them per page with `api.tagsMap` and this file
 * only renders and mutates them. Everything is keyed by target id; a
 * target carries the same tags in every engagement it is shared into, so
 * there is nothing project-specific about a tag beyond which rows a
 * project may see.
 *
 * After a mutation we invalidate the targets page, the tag map and the
 * tag list directly rather than waiting for the SSE round-trip, so the
 * operator who made the change sees it at once; the stream then settles
 * every other open tab (see lib/useLive.ts, which already routes `tags`
 * and `targets` events to these keys).
 */
import { useMemo, useState } from 'react'
import {
  Autocomplete, Box, Button, Chip, Dialog, DialogContent, DialogTitle,
  Divider, IconButton, Stack, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/Add'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { neon } from '../theme'

/** One target the dialog acts on. */
export interface TagTarget { id: number; host: string }

/** The small chip the grid and the dialog share, so a tag looks the same
 *  everywhere. `onDelete` makes it removable; without it the chip is read
 *  only (what a read-only operator sees). */
function TagChip({ label, onDelete }: { label: string; onDelete?: () => void }) {
  return (
    <Chip
      size="small"
      label={label}
      onDelete={onDelete}
      onMouseDown={(e) => e.stopPropagation()}
      sx={{
        height: 18, fontSize: 9.5, letterSpacing: '0.04em', maxWidth: 160,
        bgcolor: alpha(neon.cyan, 0.14), color: neon.cyan,
        border: `1px solid ${alpha(neon.cyan, 0.45)}`,
        '& .MuiChip-deleteIcon': {
          fontSize: 13, color: alpha(neon.cyan, 0.7),
          '&:hover': { color: neon.red },
        },
      }}
    />
  )
}

/** The Tags cell: the row's tags as chips, each removable, plus a button
 *  to add. Reads its tags from the page's tag map; a row with none shows
 *  only the add button (or nothing at all, read only). */
export function TagCell({ project, target, tags, canWrite, onEdit }: {
  project: string
  target: TagTarget
  tags: string[]
  canWrite: boolean
  onEdit: (t: TagTarget) => void
}) {
  const qc = useQueryClient()
  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['targets'] })
    void qc.invalidateQueries({ queryKey: ['target-tags-map'] })
    void qc.invalidateQueries({ queryKey: ['tags'] })
  }
  const remove = useMutation({
    mutationFn: (tag: string) =>
      api.removeTags(project, { type: 'target', ids: [target.id], tags: [tag] }),
    onSuccess: invalidate,
  })

  // A few chips inline, the rest behind a "+N" whose tooltip names them —
  // a host can carry a dozen tags and spelling them all into one grid row
  // would push everything else off the page.
  const SHOWN = 3
  const shown = tags.slice(0, SHOWN)
  const extra = tags.slice(SHOWN)

  return (
    <Stack direction="row" spacing={0.4}
      sx={{ alignItems: 'center', minWidth: 0, width: '100%' }}>
      {shown.map((t) => (
        <TagChip key={t} label={t}
          onDelete={canWrite && !remove.isPending ? () => remove.mutate(t) : undefined} />
      ))}
      {extra.length > 0 && (
        <Tooltip title={extra.join(', ')}>
          <Chip size="small" label={`+${extra.length}`}
            onMouseDown={(e) => e.stopPropagation()}
            onClick={(e) => { e.stopPropagation(); if (canWrite) onEdit(target) }}
            sx={{ height: 18, fontSize: 9.5, color: neon.muted,
                  bgcolor: alpha(neon.muted, 0.12), cursor: canWrite ? 'pointer' : 'default' }} />
        </Tooltip>
      )}
      {canWrite && (
        <Tooltip title="Add a tag">
          <IconButton size="small" aria-label={`add a tag to ${target.host}`}
            onClick={(e) => { e.stopPropagation(); onEdit(target) }}
            sx={{ p: 0.2, flexShrink: 0, color: alpha(neon.cyan, 0.65),
                  '&:hover': { color: neon.cyan } }}>
            <AddIcon sx={{ fontSize: 14 }} />
          </IconButton>
        </Tooltip>
      )}
    </Stack>
  )
}

/** Add tags to a set of targets, and remove any they already carry.
 *
 *  One dialog for a single row and for a bulk selection: the only
 *  difference is how many targets came in. The autocomplete offers the
 *  tags already in use in the project (so an operator reuses "Phase 2"
 *  rather than minting "phase2") and takes free text for a new one. */
export function TagDialog({ project, targets, onClose }: {
  project: string
  targets: TagTarget[]
  onClose: () => void
}) {
  const qc = useQueryClient()
  const [toAdd, setToAdd] = useState<string[]>([])
  const ids = useMemo(() => targets.map((t) => t.id), [targets])

  // The tags already in use, for the autocomplete's suggestions.
  const all = useQuery({
    queryKey: ['tags', project, 'target'],
    queryFn: () => api.listTags(project, 'target'),
  })
  const options = useMemo(
    () => (all.data ?? []).map((t) => t.tag), [all.data])

  // The tags currently on these targets, with how many carry each — so a
  // bulk remove shows "staging (2 of 5)" rather than pretending every row
  // has it.
  const map = useQuery({
    queryKey: ['target-tags-map', project, ids.join(',')],
    queryFn: () => api.tagsMap(project, 'target', ids),
    enabled: ids.length > 0,
  })
  const present = useMemo(() => {
    const counts = new Map<string, number>()
    for (const t of targets)
      for (const tag of (map.data?.[String(t.id)] ?? []))
        counts.set(tag, (counts.get(tag) ?? 0) + 1)
    return [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  }, [map.data, targets])

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['targets'] })
    void qc.invalidateQueries({ queryKey: ['target-tags-map'] })
    void qc.invalidateQueries({ queryKey: ['tags'] })
  }
  const add = useMutation({
    mutationFn: () => api.addTags(project, {
      type: 'target', ids, tags: toAdd.map((t) => t.trim()).filter(Boolean),
    }),
    onSuccess: () => { setToAdd([]); invalidate() },
  })
  const remove = useMutation({
    mutationFn: (tag: string) =>
      api.removeTags(project, { type: 'target', ids, tags: [tag] }),
    onSuccess: invalidate,
  })

  const many = targets.length !== 1
  const clean = toAdd.map((t) => t.trim()).filter(Boolean)

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 13,
                         letterSpacing: '0.1em', color: neon.cyan }}>
        Tags — {many ? `${targets.length} targets` : targets[0]?.host}
      </DialogTitle>
      <Divider />
      <DialogContent dividers sx={{ minHeight: 220 }}>
        <Stack spacing={2.5}>
          <Box>
            <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
                              letterSpacing: '0.14em', textTransform: 'uppercase',
                              color: alpha(neon.cyan, 0.75), mb: 1 }}>
              Add tags
            </Typography>
            <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-start' }}>
              <Autocomplete
                multiple freeSolo fullWidth size="small"
                options={options}
                value={toAdd}
                onChange={(_, v) => setToAdd(v as string[])}
                renderInput={(params) => (
                  <TextField {...params} placeholder="type or pick a tag…"
                    sx={{ '& .MuiInputBase-root': { fontSize: 12 } }} />
                )}
              />
              <Button size="small" variant="contained"
                disabled={clean.length === 0 || add.isPending}
                onClick={() => add.mutate()}
                sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 11,
                      letterSpacing: '0.06em', whiteSpace: 'nowrap', mt: 0.3 }}>
                {add.isPending ? 'Adding…' : `Add to ${targets.length}`}
              </Button>
            </Stack>
          </Box>
          <Box>
            <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
                              letterSpacing: '0.14em', textTransform: 'uppercase',
                              color: alpha(neon.pink, 0.75), mb: 1 }}>
              On {many ? 'these targets' : 'this target'}
            </Typography>
            {map.isLoading ? (
              <Typography sx={{ color: neon.muted, fontSize: 12 }}>Loading…</Typography>
            ) : present.length === 0 ? (
              <Typography sx={{ color: neon.muted, fontSize: 12 }}>
                No tags yet.
              </Typography>
            ) : (
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.7 }}>
                {present.map(([tag, n]) => (
                  <TagChip key={tag}
                    label={many ? `${tag} (${n}/${targets.length})` : tag}
                    onDelete={remove.isPending ? undefined : () => remove.mutate(tag)} />
                ))}
              </Box>
            )}
          </Box>
        </Stack>
      </DialogContent>
      <Box sx={{ px: 2, py: 1.5, display: 'flex', justifyContent: 'flex-end' }}>
        <Button size="small" variant="outlined" onClick={onClose}
          sx={{ color: neon.muted, borderColor: alpha(neon.muted, 0.4), fontSize: 11 }}>
          Done
        </Button>
      </Box>
    </Dialog>
  )
}
