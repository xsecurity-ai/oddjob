import { Suspense, lazy, useState } from 'react'
import {
  Box, Button, Chip, CircularProgress, Collapse, Dialog, DialogActions, DialogContent,
  DialogTitle, IconButton, MenuItem, Stack, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/Add'
import EditIcon from '@mui/icons-material/EditOutlined'
import DeleteIcon from '@mui/icons-material/DeleteOutlined'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, LOGBOOK_OUTCOMES, LOGBOOK_SOURCES, type LogbookEntry, type LogbookOutcome,
  type LogbookWrite,
} from '../lib/api'
import { PocModal } from './PocModal'
import { TaskDetailModal } from './GhostTasksTable'
import { neon, glow, themed } from '../theme'

const PacketModal = lazy(() => import('./PacketModal').then((m) => ({ default: m.PacketModal })))

/**
 * The target's log book: what was TRIED against it and how it went.
 *
 * Not the timeline below it. The timeline is everything that happened to
 * the host, most of it written by importers; this is attempts, each with
 * an outcome, so whoever goes through the target next -- a person or a
 * model -- can see what already failed and not try it again. That is why
 * failures are coloured as loudly as successes: they are half the point.
 */

export const OUTCOME_COLOR: Record<LogbookOutcome, string> = themed(() => ({
  success: neon.green,
  failure: neon.red,
  partial: neon.yellow,
  inconclusive: neon.muted,
  info: neon.muted,
}))

function when(iso: string): string {
  const d = new Date(iso)
  const diff = (Date.now() - d.getTime()) / 1000
  if (diff < 60) return 'just now'
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  if (diff < 86400 * 7) return `${Math.floor(diff / 86400)}d ago`
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
}

export function OutcomeChip({ outcome }: { outcome: LogbookOutcome }) {
  const c = OUTCOME_COLOR[outcome] ?? neon.muted
  return (
    <Chip size="small" label={outcome} sx={{
      height: 18, fontSize: 9.5, letterSpacing: '0.08em', textTransform: 'uppercase',
      bgcolor: alpha(c, 0.14), color: c, border: `1px solid ${alpha(c, 0.55)}`,
    }} />
  )
}

type Ref = { kind: 'web' | 'task' | 'poc'; id: number }

function RefLink({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <Button size="small" onClick={onClick}
      sx={{ px: 0.6, minWidth: 0, fontSize: 10.5, color: alpha(neon.cyan, 0.9) }}>
      {label}
    </Button>
  )
}

function Entry({ e, onEdit, onDelete, onRef, onVuln }: {
  e: LogbookEntry
  onEdit: (e: LogbookEntry) => void
  onDelete: (e: LogbookEntry) => void
  onRef: (r: Ref) => void
  onVuln?: (id: number) => void
}) {
  const [open, setOpen] = useState(false)
  const hasDetail = !!e.detail?.trim()
  return (
    <Box sx={{
      py: 1, px: 1.25, mb: 0.75, borderRadius: 1,
      background: alpha(neon.bgDeep, 0.45),
      borderLeft: `2px solid ${OUTCOME_COLOR[e.outcome] ?? neon.muted}`,
    }}>
      <Stack direction="row" spacing={1} useFlexGap
             sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <OutcomeChip outcome={e.outcome} />
        <Typography sx={{ fontSize: 12.5, color: neon.text, fontWeight: 600 }}>
          {e.action}
        </Typography>
        {e.technique && (
          <Chip size="small" label={e.technique} variant="outlined" sx={{
            height: 17, fontSize: 9.5, color: neon.purple, borderColor: alpha(neon.purple, 0.5),
          }} />
        )}
        {e.tags.map((t) => (
          <Typography key={t} sx={{ fontSize: 10, color: alpha(neon.muted, 0.8) }}>#{t}</Typography>
        ))}
        <Box sx={{ flex: 1 }} />
        <Typography sx={{ fontSize: 10.5, color: alpha(neon.cyan, 0.8) }}>
          {e.actor || e.source}
        </Typography>
        <Typography sx={{ fontSize: 10, color: alpha(neon.muted, 0.6) }}>
          {e.source}{e.automatic ? ' · auto' : ''}
          {e.project ? ` · ${e.project}` : ''}
        </Typography>
        <Typography sx={{ fontSize: 10.5, color: alpha(neon.muted, 0.9) }}
                    title={new Date(e.created_at).toLocaleString()}>
          {when(e.created_at)}
        </Typography>
        {e.can_edit && (
          <>
            <Tooltip title="Edit">
              <IconButton size="small" onClick={() => onEdit(e)} sx={{ color: neon.muted, p: 0.25 }}>
                <EditIcon sx={{ fontSize: 15 }} />
              </IconButton>
            </Tooltip>
            <Tooltip title="Delete">
              <IconButton size="small" onClick={() => onDelete(e)} sx={{ color: neon.muted, p: 0.25 }}>
                <DeleteIcon sx={{ fontSize: 15 }} />
              </IconButton>
            </Tooltip>
          </>
        )}
      </Stack>
      <Stack direction="row" spacing={0.5} useFlexGap sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        {e.hands_on_minutes != null && (
          <Typography sx={{ fontSize: 10.5, color: neon.muted, mr: 1 }}>
            {e.hands_on_minutes.toLocaleString()} min hands-on
          </Typography>
        )}
        {e.port != null && (
          <Typography sx={{ fontSize: 10.5, color: neon.muted, mr: 1 }}>port {e.port}</Typography>
        )}
        {e.url && (
          <Typography sx={{ fontSize: 10.5, color: neon.muted, mr: 1, wordBreak: 'break-all' }}>
            {e.url}
          </Typography>
        )}
        {e.web_id != null && <RefLink label={`request #${e.web_id}`}
                                      onClick={() => onRef({ kind: 'web', id: e.web_id! })} />}
        {e.task_id != null && <RefLink label={`task #${e.task_id}`}
                                       onClick={() => onRef({ kind: 'task', id: e.task_id! })} />}
        {e.vuln_id != null && onVuln && <RefLink label={`finding #${e.vuln_id}`}
                                                 onClick={() => onVuln(e.vuln_id!)} />}
        {e.poc_id != null && <RefLink label={`PoC #${e.poc_id}`}
                                      onClick={() => onRef({ kind: 'poc', id: e.poc_id! })} />}
        {hasDetail && (
          <Button size="small" onClick={() => setOpen(!open)}
            endIcon={<ExpandMoreIcon sx={{
              fontSize: 14, transition: 'transform .15s',
              transform: open ? 'rotate(180deg)' : 'none' }} />}
            sx={{ px: 0.5, minWidth: 0, fontSize: 10.5, color: alpha(neon.cyan, 0.9) }}>
            {open ? 'less' : 'detail'}
          </Button>
        )}
      </Stack>
      {hasDetail && (
        <Collapse in={open} unmountOnExit>
          {/* Markdown is stored as written and shown as written: there is
              no renderer in the bundle, and the detail is mostly commands
              and payloads, which read better verbatim anyway. */}
          <Box sx={{
            mt: 0.5, p: 1.25, borderRadius: 1, maxHeight: 360, overflow: 'auto',
            background: alpha(neon.bgDeep, 0.6),
            border: `1px solid ${alpha(neon.purple, 0.22)}`,
            fontFamily: `'Share Tech Mono', monospace`, fontSize: 11.5,
            whiteSpace: 'pre-wrap', wordBreak: 'break-word', color: alpha(neon.text, 0.92),
          }}>{e.detail}</Box>
        </Collapse>
      )}
    </Box>
  )
}

type Draft = {
  action: string; outcome: LogbookOutcome; technique: string; tags: string
  detail: string; port: string; url: string; minutes: string
}
const EMPTY: Draft = {
  action: '', outcome: 'failure', technique: '', tags: '', detail: '', port: '', url: '', minutes: '',
}

function toDraft(e: LogbookEntry): Draft {
  return {
    action: e.action, outcome: e.outcome, technique: e.technique ?? '',
    tags: e.tags.join(' '), detail: e.detail ?? '',
    port: e.port != null ? String(e.port) : '', url: e.url ?? '',
    minutes: e.hands_on_minutes != null ? String(e.hands_on_minutes) : '',
  }
}

/** Blank clears a previous report; invalid input must never be saved as zero. */
export function parseHandsOnMinutes(text: string): number | null | undefined {
  const value = text.trim()
  if (!value) return null
  if (!/^\d+$/.test(value)) return undefined
  const n = Number(value)
  return n <= 2_147_483_647 ? n : undefined
}

function toBody(d: Draft): LogbookWrite {
  const port = d.port.trim() ? Number(d.port.trim()) : null
  return {
    action: d.action.trim(), outcome: d.outcome,
    technique: d.technique.trim() || null,
    tags: d.tags.split(/[\s,]+/).map((t) => t.trim()).filter(Boolean),
    detail: d.detail.trim() || null,
    hands_on_minutes: parseHandsOnMinutes(d.minutes),
    port: Number.isFinite(port) ? port : null,
    url: d.url.trim() || null,
  }
}

function EntryDialog({ open, editing, onClose, onSave, saving, error }: {
  open: boolean
  editing: LogbookEntry | null
  onClose: () => void
  onSave: (body: LogbookWrite) => void
  saving: boolean
  error: string | null
}) {
  const [d, setD] = useState<Draft>(EMPTY)
  const [seen, setSeen] = useState<number | null | undefined>(undefined)
  // Reset the form when the dialog opens on a different entry (or a new
  // one). Done during render rather than in an effect, so the first paint
  // already shows the right values.
  const key = open ? (editing?.id ?? null) : undefined
  if (key !== seen) {
    setSeen(key)
    setD(editing ? toDraft(editing) : EMPTY)
  }
  const set = (k: keyof Draft) => (ev: { target: { value: string } }) =>
    setD({ ...d, [k]: ev.target.value })
  const tooLong = d.action.trim().length > 200
  const invalidMinutes = parseHandsOnMinutes(d.minutes) === undefined
  return (
    <Dialog open={open} onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle sx={{ fontSize: 14 }}>
        {editing ? 'Edit log book entry' : 'Add to the log book'}
      </DialogTitle>
      <DialogContent>
        <Typography sx={{ fontSize: 11.5, color: neon.muted, mb: 1.5 }}>
          Record what was tried and how it went. Failures are worth as much as
          successes: they stop the next person repeating them.
        </Typography>
        <Stack spacing={1.5}>
          <TextField label="What was tried" size="small" value={d.action} onChange={set('action')}
            autoFocus required error={tooLong}
            helperText={tooLong ? 'At most 200 characters; put the rest in detail'
              : 'One line, e.g. "SQLi on /login username param"'} />
          <Stack direction="row" spacing={1.5}>
            <TextField select label="Outcome" size="small" value={d.outcome}
              onChange={set('outcome')} sx={{ minWidth: 160 }}>
              {LOGBOOK_OUTCOMES.map((o) => <MenuItem key={o} value={o}>{o}</MenuItem>)}
            </TextField>
            <TextField label="Technique" size="small" value={d.technique}
              onChange={set('technique')} placeholder="sqli, auth, recon" sx={{ flex: 1 }} />
            <TextField label="Tags" size="small" value={d.tags} onChange={set('tags')}
              placeholder="space separated" sx={{ flex: 1 }} />
          </Stack>
          <Stack direction="row" spacing={1.5}>
            <TextField label="Port" size="small" value={d.port} onChange={set('port')}
              sx={{ width: 110 }} />
            <TextField label="URL" size="small" value={d.url} onChange={set('url')}
              sx={{ flex: 1 }} />
          </Stack>
          <TextField label="Hands-on minutes (optional)" size="small" value={d.minutes}
            onChange={set('minutes')} error={invalidMinutes} slotProps={{ htmlInput: { inputMode: 'numeric' } }}
            helperText={invalidMinutes ? 'Enter a non-negative whole number of minutes.'
              : 'Time a person actively tested this target. Leave blank if unknown; exclude unattended tool runtime.'} />
          <TextField label="Detail (markdown)" multiline minRows={5} size="small"
            value={d.detail} onChange={set('detail')}
            placeholder="Commands, payloads, responses, why it failed." />
        </Stack>
        {error && <Typography sx={{ mt: 1, fontSize: 11.5, color: neon.red }}>{error}</Typography>}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} sx={{ color: neon.muted }}>Cancel</Button>
        <Button variant="outlined" disabled={!d.action.trim() || tooLong || invalidMinutes || saving}
          onClick={() => onSave(toBody(d))}
          sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.5) }}>
          {saving ? '…' : 'Save'}
        </Button>
      </DialogActions>
    </Dialog>
  )
}

export function LogBook({ project, host, canWrite, onVuln }: {
  project: string; host: string; canWrite: boolean
  onVuln?: (id: number) => void
}) {
  const qc = useQueryClient()
  const [outcome, setOutcome] = useState('')
  const [source, setSource] = useState('')
  const [technique, setTechnique] = useState('')
  const [q, setQ] = useState('')
  const [dialog, setDialog] = useState<{ editing: LogbookEntry | null } | null>(null)
  const [ref, setRef] = useState<Ref | null>(null)

  const filters = { outcome, source, technique: technique.trim(), q: q.trim() }
  const { data, isLoading, error } = useQuery({
    queryKey: ['logbook', project, host, filters],
    queryFn: () => api.logbook(project, host, filters),
  })
  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ['logbook', project, host] }),
    qc.invalidateQueries({ queryKey: ['timeline', project, host] }),
    qc.invalidateQueries({ queryKey: ['exploration-coverage'] }),
  ])

  const save = useMutation({
    mutationFn: (body: LogbookWrite) => dialog?.editing
      ? api.editLogbook(dialog.editing.id, body)
      : api.addLogbook(project, host, body),
    onSuccess: async () => { setDialog(null); await refresh() },
  })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteLogbook(id),
    onSuccess: refresh,
  })

  const counts = data?.counts ?? {}
  return (
    <Box sx={{ mt: 3 }}>
      <Stack direction="row" spacing={1.5} useFlexGap
             sx={{ alignItems: 'center', flexWrap: 'wrap', mb: 1.5 }}>
        <Typography sx={{
          fontFamily: `'Orbitron', sans-serif`, fontSize: 11, letterSpacing: '0.16em',
          textTransform: 'uppercase', color: neon.pink, textShadow: glow(neon.pink, 0.5),
        }}>Log book</Typography>
        {LOGBOOK_OUTCOMES.filter((o) => counts[o]).map((o) => (
          <Typography key={o} sx={{ fontSize: 11, color: OUTCOME_COLOR[o] }}>
            {counts[o]} {o}
          </Typography>
        ))}
        <Box sx={{ flex: 1 }} />
        <TextField select size="small" value={outcome} onChange={(e) => setOutcome(e.target.value)}
          sx={{ minWidth: 130 }} slotProps={{ htmlInput: { style: { fontSize: 12 } },
                                               select: { displayEmpty: true } }}>
          <MenuItem value="" sx={{ fontSize: 12.5 }}>Any outcome</MenuItem>
          {LOGBOOK_OUTCOMES.map((o) => <MenuItem key={o} value={o} sx={{ fontSize: 12.5 }}>{o}</MenuItem>)}
        </TextField>
        <TextField select size="small" value={source} onChange={(e) => setSource(e.target.value)}
          sx={{ minWidth: 120 }} slotProps={{ htmlInput: { style: { fontSize: 12 } },
                                               select: { displayEmpty: true } }}>
          <MenuItem value="" sx={{ fontSize: 12.5 }}>Any source</MenuItem>
          {LOGBOOK_SOURCES.map((o) => <MenuItem key={o} value={o} sx={{ fontSize: 12.5 }}>{o}</MenuItem>)}
        </TextField>
        <TextField size="small" placeholder="technique" value={technique}
          onChange={(e) => setTechnique(e.target.value)} sx={{ width: 120 }}
          slotProps={{ htmlInput: { style: { fontSize: 12 } } }} />
        <TextField size="small" placeholder="search" value={q}
          onChange={(e) => setQ(e.target.value)} sx={{ width: 150 }}
          slotProps={{ htmlInput: { style: { fontSize: 12 } } }} />
        {canWrite && (
          <Button size="small" startIcon={<AddIcon sx={{ fontSize: 15 }} />}
            onClick={() => { save.reset(); setDialog({ editing: null }) }}
            sx={{ color: neon.green, fontSize: 11 }}>Add entry</Button>
        )}
      </Stack>

      {isLoading && <CircularProgress size={18} sx={{ color: neon.cyan }} />}
      {error && <Typography sx={{ color: neon.red, fontSize: 12.5 }}>{(error as Error).message}</Typography>}
      {data && data.items.length === 0 && (
        <Typography sx={{ color: alpha(neon.muted, 0.6), fontSize: 12.5 }}>
          {data.total === 0 && !outcome && !source && !technique && !q
            ? 'Nothing logged yet. That is not the same as nothing having been tried.'
            : 'No entries match.'}
        </Typography>
      )}
      {data?.items.map((e) => (
        <Entry key={e.id} e={e} onVuln={onVuln} onRef={setRef}
          onEdit={(x) => { save.reset(); setDialog({ editing: x }) }}
          onDelete={(x) => {
            if (window.confirm(`Delete the log book entry "${x.action}"?`)) remove.mutate(x.id)
          }} />
      ))}
      {data && data.total > data.items.length && (
        <Typography sx={{ fontSize: 11, color: neon.muted }}>
          Showing the {data.items.length} most recent of {data.total}.
        </Typography>
      )}
      {remove.isError && (
        <Typography sx={{ fontSize: 11.5, color: neon.red }}>{(remove.error as Error).message}</Typography>
      )}

      <EntryDialog open={!!dialog} editing={dialog?.editing ?? null}
        onClose={() => setDialog(null)} onSave={(b) => save.mutate(b)}
        saving={save.isPending} error={save.isError ? (save.error as Error).message : null} />
      {ref?.kind === 'web' && <Suspense fallback={null}>
        <PacketModal id={ref.id} onClose={() => setRef(null)} /></Suspense>}
      {ref?.kind === 'task' && (
        <TaskDetailModal project={project} taskId={ref.id} onClose={() => setRef(null)} />
      )}
      {ref?.kind === 'poc' && (
        <PocModal project={project} pocId={ref.id} onClose={() => setRef(null)} />
      )}
    </Box>
  )
}
