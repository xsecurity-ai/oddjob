/**
 * The evidence behind a target's WAF conclusion: what each ENDPOINT did,
 * when, and who said so.
 *
 * The section above this one is the operator's single, current summary of
 * the target — a product and a reachability word — and it stays that. This
 * is deliberately not a second conclusion and is never rolled up into it:
 * one record per act of looking, kept whole, so "the form POST was refused"
 * and "the API answered normally" are two facts rather than a summary that
 * loses one of them. Two records for one endpoint that disagree are both
 * shown, because picking one would be choosing for the operator.
 *
 * What a reader is owed, and what this renders:
 *
 *   - "not stated" is not "unknown" and neither is "none". A record with no
 *     outcome or no product says so in words.
 *   - a cited exchange that has since been deleted reads as CAPTURE
 *     MISSING, not as a blank: the record is then only as good as whoever
 *     wrote it, and that is a different thing to rely on.
 *   - the installation's product suggestion is TENTATIVE and never saved.
 *     It is offered beside the operator's own field and never adopted; a
 *     fingerprint that filled that field in would be an unattributed claim
 *     about a client's estate.
 *
 * Nothing here talks to the target. A capture is chosen from exchanges the
 * engagement has ALREADY saved, through the scoped listing, and the record
 * holds a reference to it — never a copy of the request or the response.
 * Opening a capture is a link to the existing packet view, which fetches
 * the bytes on demand and decides who may see them.
 */
import { Suspense, lazy, useState, type ReactNode } from 'react'
import {
  Alert, Box, Button, CircularProgress, Collapse, Dialog, DialogActions,
  DialogContent, DialogTitle, MenuItem, Stack, TextField, Typography, alpha,
} from '@mui/material'
import AddIcon from '@mui/icons-material/Add'
import ExpandMoreIcon from '@mui/icons-material/ExpandMore'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  api, type Target, type TargetReachability, type WafObservation,
  type WafObservationWrite,
} from '../lib/api'
import {
  EMPTY_DRAFT, OUTCOME_OPTIONS, PROVENANCE, REACHABILITY, SOURCE, SOURCE_OPTIONS,
  draftBody, draftProblem, endpointLabel, observedAtLocal, observedOn, type WafDraft,
} from '../lib/waf'
import { neon } from '../theme'

const PacketModal = lazy(() => import('./PacketModal').then((m) => ({ default: m.PacketModal })))

/* This window predates the shared type/icon scales and paints its own
 * small print; these are its local sizes, taken from the ones already on
 * this page so the section is not a second visual vocabulary. */
const SMALL = 11
const MICRO = 9.5
const CELL = 12.5
const BODY = 13
const TITLE = 13.5

/** A state as a quiet caption chip, outlined in a palette slot. The tones
 *  are the ones this window uses for the same states elsewhere. */
function ToneChip({ tone, label, dimmed }: {
  tone: 'success' | 'caution' | 'danger' | 'neutral' | 'warn'
  label: string
  dimmed?: boolean
}) {
  const color = { success: neon.green, caution: neon.yellow, danger: neon.red,
                  warn: neon.orange, neutral: neon.muted }[tone]
  return (
    <Box component="span" sx={{
      display: 'inline-block', px: 0.6, py: 0.15, borderRadius: 0.5,
      fontSize: MICRO, letterSpacing: '0.06em', whiteSpace: 'nowrap',
      color: dimmed ? neon.muted : color,
      bgcolor: alpha(color, 0.12),
      border: `1px solid ${alpha(color, dimmed ? 0.3 : 0.5)}`,
    }}>{label}</Box>
  )
}

/** Outcome → chip tone. `unknown` is deliberately neutral: somebody said
 *  the evidence does not settle it, which is not a warning. */
const OUTCOME_TONE: Record<TargetReachability,
  'success' | 'caution' | 'danger' | 'neutral'> = {
  reachable: 'success', partial: 'caution', blocked: 'danger', unknown: 'neutral',
}

/** The exchanges offered in the picker. Bounded on purpose: this is a
 *  chooser, not a listing, and an engagement can hold hundreds of
 *  thousands of exchanges on one host. The id box beside it is the way to
 *  a capture the search did not reach. */
const PICKER_LIMIT = 20

function Small({ children }: { children: ReactNode }) {
  return (
    <Typography component="span" sx={{
      fontSize: SMALL, color: neon.muted,
      // Not a button's caption: inheriting the display face and the
      // uppercase tracking from a Button ancestor turns "No date given"
      // into a shouted label that reads as a value.
      fontFamily: 'inherit', textTransform: 'none', letterSpacing: 'normal',
    }}>
      {children}
    </Typography>
  )
}

/** "GET /api/login · 403" — the exchange as the record cites it. */
function captureLine(c: NonNullable<WafObservation['capture']>): string {
  return [c.method || null, c.url].filter(Boolean).join(' ')
    + (c.status_code != null ? ` · ${c.status_code}` : '')
}

/** One storable field of the record. An absent value is said in words,
 *  never left as a blank that reads as "no". */
function Stated({ label, value, missing }: {
  label: string; value: string | null; missing: string
}) {
  return (
    <Box sx={{ minWidth: 0 }}>
      <Typography sx={{
        fontSize: MICRO, letterSpacing: '0.16em', textTransform: 'uppercase',
        color: alpha(neon.cyan, 0.75), mb: 0.25,
      }}>{label}</Typography>
      <Box sx={{ fontSize: BODY, color: value ? neon.text : neon.muted,
                 fontStyle: value ? 'normal' : 'italic', wordBreak: 'break-word' }}>
        {value ?? missing}
      </Box>
    </Box>
  )
}

function RecordRow({ r, canWrite, onEdit, onDelete, onOpenCapture }: {
  r: WafObservation
  canWrite: boolean
  onEdit: (r: WafObservation) => void
  onDelete: (r: WafObservation) => void
  onOpenCapture: (id: number) => void
}) {
  const [open, setOpen] = useState(false)
  const outcome = r.observed_result ? REACHABILITY[r.observed_result] : null
  const provenance = PROVENANCE[r.provenance]
  // A capture the server could not confirm as this engagement's arrives
  // in the same shape as one that was pruned, and the sentence that
  // tells them apart is the server's. It names no other engagement.
  const withheld = r.capture_withheld
  const on = observedOn(r.observed_at)
  const id = `waf-obs-${r.id}`

  return (
    <Box sx={{ borderTop: `1px solid ${alpha(neon.purple, 0.2)}`, py: 0.75 }}>
      <Stack direction="row" spacing={1} useFlexGap sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <Button
          size="small" onClick={() => setOpen((v) => !v)}
          aria-expanded={open} aria-controls={id}
          startIcon={<ExpandMoreIcon sx={{
            transition: 'transform 120ms', transform: open ? 'rotate(180deg)' : 'none' }} />}
          sx={{ minWidth: 0, px: 0.5, color: neon.text, textTransform: 'none',
                // Inherit the window's body face rather than naming one: on
                // a theme that brings its own face, this must follow it.
                fontFamily: 'inherit',
                fontSize: CELL, wordBreak: 'break-all',
                '& .MuiButton-startIcon': { mr: 0.5 } }}>
          {endpointLabel(r.endpoint)}
        </Button>
        {outcome
          ? <ToneChip tone={OUTCOME_TONE[r.observed_result!]} label={outcome.label} />
          : <Small>Outcome not stated</Small>}
        <Small>{on ?? 'No date given'}</Small>
        <ToneChip tone="neutral" label={SOURCE[r.source]?.label ?? r.source} dimmed />
        {withheld && <ToneChip tone="caution" label="Capture not shown here" />}
        {!withheld && provenance.missing
          && <ToneChip tone="warn" label="Capture missing" />}
      </Stack>

      <Collapse in={open} unmountOnExit>
        <Box id={id} sx={{ pl: 0.5, pr: 0.5, pt: 1 }}>
          <Box sx={{
            display: 'grid', gap: 1.5,
            gridTemplateColumns: 'repeat(auto-fill, minmax(180px, 1fr))',
          }}>
            <Stated label="Product" value={r.product} missing="Product not stated" />
            <Stated label="Outcome"
              value={outcome ? outcome.label : null}
              missing="Not stated — the record does not say what happened" />
            <Stated label="Observed" value={on} missing="Undated — nobody gave a date" />
            <Stated label="Recorded by" value={r.recorded_by} missing="Author not recorded" />
            <Stated label="Source"
              value={SOURCE[r.source]?.label ?? r.source} missing="Not stated" />
            <Stated label="Captured exchange"
              value={r.capture ? captureLine(r.capture) : withheld ? null : provenance.label}
              missing={withheld ? 'Not shown here' : 'Capture missing'} />
          </Box>

          <Box sx={{ mt: 1 }}>
            <Typography sx={{
              fontSize: MICRO, letterSpacing: '0.16em', textTransform: 'uppercase',
              color: alpha(neon.cyan, 0.75), mb: 0.25,
            }}>Notes</Typography>
            <Box sx={{ fontSize: BODY, whiteSpace: 'pre-wrap', wordBreak: 'break-word',
                       color: r.note ? neon.text : neon.muted,
                       fontStyle: r.note ? 'normal' : 'italic' }}>
              {r.note ?? 'No notes on this record.'}
            </Box>
          </Box>

          {withheld && (
            // The server's own words, which never name another engagement
            // and never claim the capture does not exist. Nothing in this
            // record was derived from its response — including the
            // suggestion, which is why this one carries none.
            <Alert severity="warning" sx={{ mt: 1 }}>{withheld}</Alert>
          )}
          {!withheld && provenance.missing && (
            <Alert severity="warning" sx={{ mt: 1 }}>{provenance.meaning}</Alert>
          )}

          {r.suggested_product && (
            // TENTATIVE. Never written to `product`, never offered as a
            // one-click "accept": the product field is the operator's own
            // statement, and this is the installation's opinion beside it.
            <Alert severity="info" icon={false} sx={{ mt: 1 }}>
              Suggested, not recorded: <b>{r.suggested_product}</b>.
              {' '}{r.suggestion}
              {canWrite && ' If you agree, set it yourself with Edit — it is not applied for you.'}
            </Alert>
          )}

          <Stack direction="row" spacing={1} useFlexGap sx={{ mt: 1, alignItems: 'center', flexWrap: 'wrap' }}>
            {r.capture && (
              <Button size="small" onClick={() => onOpenCapture(r.capture!.id)}
                sx={{ minWidth: 0, px: 0.6, fontSize: SMALL, color: alpha(neon.cyan, 0.9) }}>
                Open the saved exchange
              </Button>
            )}
            {r.web_address_id != null && !r.capture && !withheld && (
              <Small>Saved exchange #{r.web_address_id} is no longer on file.</Small>
            )}
            {canWrite && <>
              <Button size="small" onClick={() => onEdit(r)}
                sx={{ minWidth: 0, px: 0.6, fontSize: SMALL }}>Edit</Button>
              <Button size="small" onClick={() => onDelete(r)}
                sx={{ minWidth: 0, px: 0.6, fontSize: SMALL, color: alpha(neon.red, 0.9) }}>
                Withdraw
              </Button>
            </>}
            <Small>{`Record ${r.id} · written ${observedOn(r.recorded_at) ?? ''}`}</Small>
          </Stack>
        </Box>
      </Collapse>
    </Box>
  )
}

/** The exchange picker: exchanges saved on this host, from the scoped
 *  listing. It sends nothing to the target and fetches no body — the
 *  listing carries a summary per exchange, which is all a chooser needs.
 *
 *  What the picker lists is NOT the same set as what the server will
 *  accept on a shared target: this listing shows the HOST, and the server
 *  cites only an exchange a durable record attributes to this engagement
 *  (see `app/wafattrib.py`). A same-URL exchange another engagement made
 *  is listed here and refused there, so the copy says so rather than
 *  letting the refusal arrive as a surprise. */
function CapturePicker({ project, host, value, onChange, disabled }: {
  project: string; host: string; value: number | null
  onChange: (id: number, url: string) => void
  disabled?: boolean
}) {
  const [term, setTerm] = useState('')
  const q = useQuery({
    queryKey: ['waf-capture-picker', project, host, term],
    queryFn: () => api.web({ project, host, q: term.trim() || undefined,
                             sort: 'url', order: 'asc', limit: PICKER_LIMIT }),
    staleTime: 30_000,
    // Only a writer is offered this form at all; nothing is fetched for a
    // reader, and nothing is fetched for a form nobody opened.
    enabled: !disabled,
  })
  const items = q.data?.items ?? []
  const known = items.some((w) => w.id === value)

  return (
    <Stack spacing={1}>
      <TextField size="small" label="Find a saved exchange on this host"
        value={term} disabled={disabled}
        onChange={(e) => setTerm(e.target.value)}
        slotProps={{ inputLabel: { shrink: true } }}
        helperText="Searches exchanges already saved against this target. Nothing is requested from it. On a shared target only an exchange recorded as this engagement\u2019s may be cited." />
      {q.isLoading && <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
        <CircularProgress size={14} /> <Small>Loading saved exchanges…</Small>
      </Stack>}
      {q.isError && <Alert severity="error">
        Could not load saved exchanges: {(q.error as Error).message}.
        The ID field below still works.
      </Alert>}
      {!q.isLoading && !q.isError && !items.length && (
        <Small>No saved exchange on this host matches. Leave the capture off, or enter an ID if you know one.</Small>
      )}
      {items.length > 0 && <TextField select size="small" label="Captured exchange"
        disabled={disabled}
        onChange={(e) => {
          const id = Number(e.target.value)
          const w = items.find((x) => x.id === id)
          onChange(id, w?.url ?? '')
        }}
        slotProps={{ inputLabel: { shrink: true } }}
        // React rejects `undefined` as a select's value, so "nothing
        // chosen yet" is the empty string here and only here.
        value={value != null && known ? String(value) : ''}
        helperText={(q.data?.total ?? 0) > PICKER_LIMIT
          ? `Showing the first ${PICKER_LIMIT} of ${q.data!.total.toLocaleString()} matches. Narrow the search, or use the ID.`
          : `${items.length} exchange${items.length === 1 ? '' : 's'}`}>
        {items.map((w) => (
          <MenuItem key={w.id} value={String(w.id)}>
            {`${w.method || 'GET'} ${w.url}${w.status_code != null ? ` · ${w.status_code}` : ''}`}
          </MenuItem>
        ))}
      </TextField>}
    </Stack>
  )
}

function ObservationForm({ project, host, target, editing, onDone, onCancel }: {
  project: string
  host: string
  /** The target as the server last returned it. Only its name is read,
   *  by the exchange picker's scope. */
  target: Target
  editing: WafObservation | null
  onDone: () => void
  onCancel: () => void
}) {
  const qc = useQueryClient()
  const [draft, setDraft] = useState<WafDraft>(() => (editing ? {
    endpoint: editing.endpoint,
    web_address_id: editing.web_address_id,
    product: editing.product ?? '',
    observed_result: editing.observed_result ?? '',
    source: editing.source,
    observed_at: observedAtLocal(editing.observed_at),
    note: editing.note ?? '',
  } : { ...EMPTY_DRAFT }))
  // The locator of the exchange the picker chose, for the caption under
  // the ID field. The ID is the record's; the URL is shown, not stored.
  const [capturedUrlOffered, setCapturedUrlOffered] = useState<string>(
    editing?.capture?.url ?? '')
  const problem = draftProblem(draft)
  const set = (patch: Partial<WafDraft>) => setDraft((d) => ({ ...d, ...patch }))

  const save = useMutation({
    mutationFn: async (body: WafObservationWrite) => editing
      ? api.editWafObservation(project, host, editing.id, body)
      : api.addWafObservation(project, host, body),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['waf-observations', project, host] }),
        qc.invalidateQueries({ queryKey: ['target-detail'] }),
        qc.invalidateQueries({ queryKey: ['target-waf-summary'] }),
      ])
      onDone()
    },
  })

  return (
    <Box component="form" onSubmit={(e) => {
      e.preventDefault()
      if (problem || save.isPending) return
      save.mutate(draftBody(draft))
    }}>
      <Stack spacing={1.5}>
        <Typography variant="body2" color="text.secondary">
          What one endpoint did, and how you know. The author and the time of
          writing are recorded by the server; a date you leave blank stays blank.
        </Typography>
        <TextField size="small" required autoFocus label="Endpoint"
          value={draft.endpoint} disabled={save.isPending}
          placeholder="/api/login or POST /api/login"
          onChange={(e) => set({ endpoint: e.target.value })}
          slotProps={{ inputLabel: { shrink: true }, htmlInput: { maxLength: 8192 } }}
          helperText="A path, or METHOD /path. One record per endpoint per act of looking." />
        <TextField select size="small" label="Source"
          value={draft.source} disabled={save.isPending}
          onChange={(e) => set({ source: e.target.value as WafDraft['source'] })}
          slotProps={{ inputLabel: { shrink: true } }}
          helperText={SOURCE[draft.source].meaning}>
          {SOURCE_OPTIONS.map((s) => <MenuItem key={s.value} value={s.value}>{s.label}</MenuItem>)}
        </TextField>

        <CapturePicker project={project} host={target.host} value={draft.web_address_id}
          disabled={save.isPending}
          onChange={(id, url) => { set({ web_address_id: id }); setCapturedUrlOffered(url) }} />
        <TextField size="small" label="Or a saved exchange ID"
          value={draft.web_address_id ?? ''} disabled={save.isPending}
          onChange={(e) => {
            const v = e.target.value.trim()
            set({ web_address_id: v ? Number(v) : null })
            if (!v) setCapturedUrlOffered('')
          }}
          slotProps={{
            inputLabel: { shrink: true },
            htmlInput: { inputMode: 'numeric', pattern: '[0-9]*' },
          }}
          helperText={draft.web_address_id != null
            ? (capturedUrlOffered
              ? `Cites exchange #${draft.web_address_id}: ${capturedUrlOffered}`
              : `Cites exchange #${draft.web_address_id}. It must be saved on this target `
                + 'and recorded as this engagement\u2019s; the server refuses one it cannot '
                + 'confirm as yours, even where another engagement saved the same address.')
            : 'Optional. Leave empty for a record that only says what you saw.'} />

        <TextField size="small" label="Product or signature you confirmed"
          value={draft.product} disabled={save.isPending}
          onChange={(e) => set({ product: e.target.value })}
          slotProps={{ inputLabel: { shrink: true }, htmlInput: { maxLength: 255 } }}
          helperText="Leave blank if you have not determined it. Blank means not stated, not 'none'." />
        <TextField select size="small" label="Outcome"
          value={draft.observed_result} disabled={save.isPending}
          onChange={(e) => set({ observed_result: e.target.value as WafDraft['observed_result'] })}
          slotProps={{ inputLabel: { shrink: true } }}
          helperText={draft.observed_result
            ? REACHABILITY[draft.observed_result].meaning
            : 'Leave as not stated if the evidence does not settle it.'}>
          {OUTCOME_OPTIONS.map((o) => <MenuItem key={o.value || 'none'} value={o.value}>{o.label}</MenuItem>)}
        </TextField>
        <TextField size="small" type="datetime-local" label="Observed at"
          value={draft.observed_at} disabled={save.isPending}
          onChange={(e) => set({ observed_at: e.target.value })}
          slotProps={{ inputLabel: { shrink: true } }}
          helperText="When it was seen, if known. Never filled in with today's date for you." />        <TextField size="small" label="Evidence notes" multiline minRows={3}
          value={draft.note} disabled={save.isPending}
          onChange={(e) => set({ note: e.target.value })}
          slotProps={{ inputLabel: { shrink: true }, htmlInput: { maxLength: 20000 } }}
          helperText="What the evidence showed and how it was obtained. Do not paste response bodies." />

        {problem && <Alert severity="info">{problem}</Alert>}
        {save.isError && <Alert severity="error">{(save.error as Error).message}</Alert>}
        <DialogActions sx={{ px: 0 }}>
          <Button size="small" onClick={onCancel} disabled={save.isPending}>Cancel</Button>
          <Button type="submit" size="small" variant="contained"
            disabled={!!problem || save.isPending}>
            {editing ? 'Save changes' : 'Add observation'}
          </Button>
        </DialogActions>
      </Stack>
    </Box>
  )
}

export function WafEvidence({ project, host, target, canWrite }: {
  project: string
  host: string
  /** This project's write grant, resolved by the host window. A reader
   *  sees the evidence and is offered no way to write it. */
  canWrite: boolean
  /** The target detail already loaded by the host window: the endpoint
   *  counts just say whether there is anything to look for. */
  target: Target
}) {
  const qc = useQueryClient()
  const writable = canWrite
  const [take, setTake] = useState(50)
  const [form, setForm] = useState<{ editing: WafObservation | null } | null>(null)
  const [deleting, setDeleting] = useState<WafObservation | null>(null)
  const [packet, setPacket] = useState<number | null>(null)

  const q = useQuery({
    queryKey: ['waf-observations', project, host, take],
    queryFn: () => api.wafObservations(project, host, { limit: take }),
  })

  const remove = useMutation({
    mutationFn: (r: WafObservation) => api.deleteWafObservation(project, host, r.id),
    onSuccess: async () => {
      setDeleting(null)
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['waf-observations', project, host] }),
        qc.invalidateQueries({ queryKey: ['target-detail'] }),
      ])
    },
  })

  const items = q.data?.items ?? []
  const total = q.data?.total ?? 0

  return (
    <Box>
      <Stack direction="row" spacing={1} useFlexGap
        sx={{ alignItems: 'center', flexWrap: 'wrap', mb: 1 }}>
        <Box sx={{ flex: 1, minWidth: 200 }}>
          <Typography sx={{ fontSize: TITLE, fontWeight: 700, color: neon.text }}>
            Evidence
          </Typography>
          <Typography variant="body2" color="text.secondary">
            Endpoint by endpoint, newest observation first. The WAF observation
            above stays the operator&apos;s own conclusion; nothing here changes it.
          </Typography>
        </Box>
        {writable && (
          // The one obvious action for a writer, beside the heading it
          // belongs to. A reader is never shown it — and a reader pressing
          // for it would be refused by the server anyway.
          <Button size="small" variant="outlined" startIcon={<AddIcon />}
            onClick={() => setForm({ editing: null })}>
            Add observation
          </Button>
        )}
      </Stack>

      {q.isLoading && (
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center', py: 1 }}>
          <CircularProgress size={14} /> <Small>Loading evidence…</Small>
        </Stack>
      )}

      {q.isError && (
        <Alert severity="error" sx={{ mb: 1 }}
          action={<Button size="small" onClick={() => void q.refetch()}>Retry</Button>}>
          Evidence could not be loaded: {(q.error as Error).message}
        </Alert>
      )}

      {!q.isLoading && !q.isError && !items.length && (
        <Typography sx={{ fontSize: CELL, color: alpha(neon.muted, 0.8), py: 1 }}>
          No evidence recorded for this engagement.
          {(target.web_services ?? 0) > 0
            ? ` This host has ${target.web_services} open web service`
              + `${target.web_services === 1 ? '' : 's'} to look at.`
            : ''}
          {!writable && ' Recording evidence needs write access to this project.'}
        </Typography>
      )}

      {items.map((r) => (
        <RecordRow key={r.id} r={r} canWrite={writable}
          onEdit={(row) => setForm({ editing: row })}
          onDelete={setDeleting}
          onOpenCapture={setPacket} />
      ))}

      {total > items.length && (
        <Stack direction="row" spacing={1} sx={{ alignItems: 'center', pt: 1 }}>
          <Small>{`Showing ${items.length} of ${total.toLocaleString()}`}</Small>
          <Button size="small" onClick={() => setTake((n) => Math.min(n + 50, 1000))}
            disabled={take >= 1000}>
            Show more
          </Button>
        </Stack>
      )}

      {form && (
        <Dialog open onClose={() => setForm(null)} maxWidth="sm" fullWidth>
          <DialogTitle>{form.editing ? 'Correct this observation' : 'Record an observation'}</DialogTitle>
          <DialogContent>
            <ObservationForm key={form.editing?.id ?? 'new'} project={project} host={host}
              target={target} editing={form.editing}
              onDone={() => setForm(null)} onCancel={() => setForm(null)} />
          </DialogContent>
        </Dialog>
      )}

      {deleting && (
        <Dialog open onClose={() => setDeleting(null)} maxWidth="xs" fullWidth>
          <DialogTitle>Withdraw this record?</DialogTitle>
          <DialogContent>
            <Typography variant="body2">
              {`The evidence for ${endpointLabel(deleting.endpoint)} will be removed from `
                + 'the list. The withdrawal is kept in this project\u2019s audit trail, '
                + 'and the target\u2019s own WAF observation is not changed.'}
            </Typography>
            {remove.isError && <Alert severity="error" sx={{ mt: 1 }}>
              {(remove.error as Error).message}
            </Alert>}
          </DialogContent>
          <DialogActions>
            <Button size="small" onClick={() => setDeleting(null)}
              disabled={remove.isPending}>Cancel</Button>
            <Button size="small" variant="contained" color="error"
              disabled={remove.isPending} onClick={() => remove.mutate(deleting)}>
              Withdraw record
            </Button>
          </DialogActions>
        </Dialog>
      )}

      {packet !== null && (
        // The existing packet view. It fetches the exchange ON DEMAND --
        // the listing carries no body and this record carries no copy --
        // behind the permission it already enforces. It renders the saved
        // bytes and fetches nothing from the target.
        <Suspense fallback={null}><PacketModal id={packet} onClose={() => setPacket(null)} /></Suspense>
      )}
    </Box>
  )
}
