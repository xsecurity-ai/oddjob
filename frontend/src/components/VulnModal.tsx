/** One finding, in full, with every host it was found on.
 *
 * The table has a row per (finding, host) because that is the unit of
 * work. But the text that makes a finding actionable — the detail, the
 * background, the fix — does not fit in a cell, and the first question
 * anyone asks is "where else is this?". Answering that by scrolling a
 * table of thousands of rows is not reasonable, so the server groups
 * them and this shows the group.
 */
import {
  Alert, Box, Button, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle, Divider, Link, MenuItem, Select, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import CloseIcon from '@mui/icons-material/Close'
import DeleteIcon from '@mui/icons-material/Delete'
import IconButton from '@mui/material/IconButton'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, api, type SecretValidationDetail, type VulnDetail } from '../lib/api'
import { SECRET_VALIDATION_COLOR, SECRET_VALIDATION_LABEL } from '../lib/secretValidation'
import { SEVERITY_COLOR, severityKey } from '../lib/severity'
import { TRIAGE, triageKey } from '../lib/triage'
import { useOptimistic } from '../lib/useOptimistic'
import { useMarkTriage, useSetSeverity } from './TriageButtons'
import { LIFECYCLE_COLOR, LIFECYCLE_LABEL } from '../lib/lifecycle'
import {
  POE, VERIFICATION, VERIFICATION_COLOR,
} from '../lib/verification'
import { neon, glow } from '../theme'
import { useAuth } from '../lib/auth'

/** A long scanner paragraph, shown as written rather than reflowed:
 *  the line breaks in a tool's output usually mean something. */
import { IntelBacklinks } from './IntelBacklinks'

function Prose({ label, text }: { label: string; text: string | null | undefined }) {
  if (!text?.trim()) return null
  return (
    <Box>
      <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10.5,
                        letterSpacing: '0.16em', color: neon.cyan, mb: 0.75 }}>
        {label.toUpperCase()}
      </Typography>
      <Typography component="pre" sx={{
        fontFamily: `'Share Tech Mono', monospace`, fontSize: 12.5,
        color: neon.text, whiteSpace: 'pre-wrap', wordBreak: 'break-word',
        m: 0, lineHeight: 1.55,
      }}>
        {text.trim()}
      </Typography>
    </Box>
  )
}

/** The formal verification panel: status, proof strength (POE level),
 *  and the verbatim evidence quotes the status rests on.
 *
 *  A finding is `verified` only when a bound proof/response and every
 *  quote support it -- the server enforces that, so setting the status
 *  to `verified` here can be refused with a 422, which is shown rather
 *  than swallowed. The quotes are managed here because this is where
 *  the evidence a reader checks actually lives.
 *
 *  Its own component so its hooks stay out of the modal's render path
 *  and never land after an early return. */
function VerificationPanel({ data, canWrite }: {
  data: VulnDetail; canWrite: boolean
}) {
  const qc = useQueryClient()
  const [quote, setQuote] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['vuln', data.id] })
    void qc.invalidateQueries({ queryKey: ['vulns'] })
  }
  // Status and proof strength, optimistically (#552). Both answer with
  // the refreshed finding, which is written into the cache and is what
  // the control ends on -- the server decides `verified`, and a 422
  // ("the quotes do not support it") puts the select back and says so
  // in an alert that outlives this window.
  const opt = useOptimistic()
  const statusKey = `vuln:${data.id}:verification_status`
  const poeKey = `vuln:${data.id}:poe_level`
  const saveVerification = (field: 'status' | 'poe_level', value: string) => {
    const label = field === 'status'
      ? `set the verification status to ${VERIFICATION.find((o) => o.value === value)?.label ?? value}`
      : `set the proof strength to ${POE.find((o) => o.value === value)?.label ?? value}`
    setErr(null)
    return opt.run<string, VulnDetail>({
      key: field === 'status' ? statusKey : poeKey,
      next: value,
      label,
      send: () => api.setVerification(data.id, { [field]: value }),
      reconcile: (r) => field === 'status' ? r.verification_status : r.poe_level,
      onSuccess: (r) => {
        qc.setQueryData(['vuln', data.id], r)
        void qc.invalidateQueries({ queryKey: ['vulns'] })
      },
    })
  }
  const add = useMutation({
    mutationFn: (q: string) => api.addEvidence(data.id, q),
    onSuccess: () => { setQuote(''); setErr(null); invalidate() },
    onError: (e) => setErr((e as Error).message),
  })
  const del = useMutation({
    mutationFn: (qid: number) => api.deleteEvidence(data.id, qid),
    onSuccess: invalidate,
  })

  const v = data.verification
  const shownStatus = opt.value(statusKey, data.verification_status)
  const sc = VERIFICATION_COLOR[shownStatus] ?? neon.muted
  // The stored status says `verified` but the recomputed evidence no
  // longer supports it: the one thing this panel exists to surface.
  // The STORED one, not the optimistic pick: staleness is a fact about
  // what the server holds.
  const stale = data.verification_status === 'verified'
    && v !== null && !v.supported

  return (
    <Box>
      <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10.5,
                        letterSpacing: '0.16em', color: neon.cyan, mb: 0.75 }}>
        VERIFICATION
      </Typography>
      <Stack direction="row" spacing={1.5} sx={{ flexWrap: 'wrap', rowGap: 1 }}>
        <TextField select size="small" label="Status"
          value={opt.value(statusKey, data.verification_status)}
          disabled={!canWrite}
          onChange={(e) => void saveVerification('status', e.target.value)}
          slotProps={{ inputLabel: { shrink: true } }}
          sx={{ minWidth: 170 }}>
          {VERIFICATION.map((o) => (
            <MenuItem key={o.value} value={o.value}
              sx={{ fontSize: 12.5, color: o.color }}>{o.label}</MenuItem>
          ))}
        </TextField>
        <TextField select size="small" label="Proof strength (POE)"
          value={opt.value(poeKey, data.poe_level)}
          disabled={!canWrite}
          onChange={(e) => void saveVerification('poe_level', e.target.value)}
          slotProps={{ inputLabel: { shrink: true } }}
          sx={{ minWidth: 190 }}>
          {POE.map((o) => (
            <MenuItem key={o.value} value={o.value}
              sx={{ fontSize: 12.5 }}>{o.label}</MenuItem>
          ))}
        </TextField>
      </Stack>

      {v && (
        <Typography sx={{ fontSize: 11, mt: 0.75,
                          color: v.supported ? neon.green : neon.muted }}>
          {v.supported
            ? `Supported: ${v.why}.`
            : `Not supported: ${v.why}.`}
        </Typography>
      )}
      {stale && (
        <Alert severity="warning" variant="outlined"
          sx={{ fontSize: 11.5, mt: 0.75 }}>
          This finding is marked verified, but its bound proof/response no
          longer carries every quote. Re-verify or change the status.
        </Alert>
      )}
      {err && (
        <Alert severity="warning" variant="outlined" sx={{ fontSize: 11.5, mt: 0.75 }}
          onClose={() => setErr(null)}>{err}</Alert>
      )}

      {/* The evidence quotes. Each must appear VERBATIM in the bound
          proof/response; the tick/cross says whether it does. */}
      <Box sx={{ mt: 1 }}>
        {(data.evidence_quotes ?? []).length === 0 && (
          <Typography sx={{ fontSize: 11, color: neon.muted }}>
            No evidence quotes. Add the exact strings that must appear in
            the bound proof or response for this to be verified.
          </Typography>
        )}
        {(data.evidence_quotes ?? []).map((q) => (
          <Stack key={q.id} direction="row" spacing={1}
            sx={{ alignItems: 'center', mb: 0.5 }}>
            <Box sx={{ fontSize: 12, width: 14,
                       color: q.present === true ? neon.green
                         : q.present === false ? neon.red : neon.muted }}>
              {q.present === true ? '✓' : q.present === false ? '✗' : '–'}
            </Box>
            <Box sx={{ flex: 1, fontFamily: `'Share Tech Mono', monospace`,
                       fontSize: 11.5, color: neon.text, overflow: 'hidden',
                       textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
              title={q.quote}>
              {q.quote}
            </Box>
            {canWrite && (
              <IconButton size="small" onClick={() => del.mutate(q.id)}
                disabled={del.isPending}
                sx={{ color: neon.muted }}>
                <DeleteIcon sx={{ fontSize: 14 }} />
              </IconButton>
            )}
          </Stack>
        ))}
        {canWrite && (
          <Stack direction="row" spacing={1} sx={{ mt: 0.75 }}>
            <TextField size="small" placeholder="A string that must appear verbatim"
              value={quote} onChange={(e) => setQuote(e.target.value)}
              sx={{ flex: 1 }} />
            <Button size="small" variant="outlined"
              disabled={!quote.trim() || add.isPending}
              onClick={() => add.mutate(quote)}
              sx={{ textTransform: 'none', fontSize: 12.5 }}>
              Add quote
            </Button>
          </Stack>
        )}
      </Box>
      <Typography sx={{ fontSize: 11, color: neon.muted, mt: 0.5 }}>
        Verified means a bound proof or captured response contains every
        quote verbatim (responses are decoded first). Marked{' '}
        <Box component="span" sx={{ color: sc }}>
          {data.verification_status}
        </Box>.
      </Typography>
    </Box>
  )
}

/** The credential behind a secret finding: masked until asked for.
 *
 *  Masked by DEFAULT rather than hidden behind a tab, because the
 *  point is that somebody opening a finding should see that there
 *  is a value here without the value being on screen -- in a
 *  screen share, a screenshot, or over a shoulder.
 *
 *  Fetched on click, never with the finding. The modal is opened
 *  constantly while triaging; the credential is wanted rarely, and
 *  each reveal is written to the audit log, so fetching it eagerly
 *  would record a reveal nobody asked for and make the log useless
 *  as evidence of who actually looked.
 */
function SecretField({ vulnId }: { vulnId: number }) {
  const [shown, setShown] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [storing, setStoring] = useState(false)
  const [storeVal, setStoreVal] = useState('')
  const [storeDetector, setStoreDetector] = useState('')
  const [storeErr, setStoreErr] = useState<string | null>(null)
  const [storeBusy, setStoreBusy] = useState(false)

  const reveal = async () => {
    setBusy(true); setErr(null)
    try {
      const r = await api.revealSecret(vulnId)
      setShown(r.secret)
    } catch (e) {
      // A 404 here is the ordinary case for older findings, not a
      // fault, so it is said plainly rather than as an error.
      setErr(String(e).includes('404')
        ? 'No credential is stored for this finding.'
        : String(e))
    } finally {
      setBusy(false)
    }
  }

  const store = async () => {
    if (!storeVal.trim()) return
    setStoreBusy(true); setStoreErr(null)
    try {
      await api.storeSecret(vulnId, {
        secret: storeVal.trim(),
        detector: storeDetector.trim() || null,
      })
      setShown(storeVal.trim())
      setStoring(false)
      setStoreVal('')
      setStoreDetector('')
    } catch (e) {
      setStoreErr(String(e))
    } finally {
      setStoreBusy(false)
    }
  }

  return (
    <Box>
      <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10.5,
                        letterSpacing: '0.16em', color: neon.red, mb: 0.75 }}>
        CREDENTIAL
      </Typography>
      <Stack
        direction="row"
        spacing={1}
        sx={{
          alignItems: "center",
          flexWrap: 'wrap',
          gap: 1
        }}>
        <Typography component="pre" sx={{
          fontFamily: `'Share Tech Mono', monospace`, fontSize: 12.5,
          color: shown ? neon.red : neon.muted, m: 0,
          px: 1, py: 0.5, borderRadius: 0.5,
          background: alpha(shown ? neon.red : neon.muted, 0.1),
          whiteSpace: 'pre-wrap', wordBreak: 'break-all',
          userSelect: shown ? 'all' : 'none',
        }}>
          {shown ?? '••••••••••••••••'}
        </Typography>
        {!shown && (
          <Button size="small" variant="outlined" disabled={busy}
            onClick={reveal}
            sx={{ color: neon.red, borderColor: alpha(neon.red, 0.5),
                  fontSize: 11.5 }}>
            {busy ? 'Revealing…' : 'Reveal secret'}
          </Button>
        )}
        {shown && (
          <Button size="small" onClick={() => setShown(null)}
            sx={{ color: neon.muted, fontSize: 11.5 }}>
            Hide
          </Button>
        )}
        <Button size="small" variant="outlined"
          onClick={() => setStoring(!storing)}
          sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.4),
                fontSize: 11.5 }}>
          Store secret
        </Button>
      </Stack>
      {storing && (
        <Box sx={{ mt: 1 }}>
          <TextField
            fullWidth size="small" multiline minRows={2}
            placeholder="Paste the credential value…"
            value={storeVal}
            onChange={(e) => setStoreVal(e.target.value)}
            slotProps={{ input: { style: { fontFamily: `'Share Tech Mono', monospace`, fontSize: 12 } } }}
          />
          <TextField
            fullWidth size="small"
            placeholder="Detector (optional, e.g. AWS Access Key)"
            value={storeDetector}
            onChange={(e) => setStoreDetector(e.target.value)}
            sx={{ mt: 0.5 }}
          />
          {storeErr && (
            <Typography sx={{ fontSize: 11, color: neon.red, mt: 0.5 }}>
              {storeErr}
            </Typography>
          )}
          <Button size="small" variant="contained" disabled={storeBusy || !storeVal.trim()}
            onClick={store}
            sx={{ mt: 0.75, color: '#000', bgcolor: neon.cyan, fontSize: 11.5 }}>
            {storeBusy ? 'Storing…' : 'Save credential'}
          </Button>
        </Box>
      )}
      <Typography sx={{ fontSize: 11, color: neon.muted, mt: 0.5 }}>
        {err ?? (shown
          ? 'Revealed. This was written to the audit log with your name.'
          : 'Hidden by default. Revealing is recorded in the audit log.')}
      </Typography>
    </Box>
  );
}

/** Whether the credential is live, and the button that asks (#444).
 *
 *  The value never comes through here: the server queues a Ghost task
 *  that fetches it on its own identity, and this shows only the verdict,
 *  the validator and the hosts it contacted.
 *
 *  When the engagement's rules of engagement do not permit validation,
 *  the first press is refused with the reason, and a second, explicit
 *  confirmation is offered -- "the client has permitted validating this
 *  key" -- which the server records against the operator's name. Never
 *  one click: sending a client's key to its issuer is a decision.
 */
function SecretValidationField({ vulnId, detail, canAsk }: {
  vulnId: number
  detail: SecretValidationDetail | null | undefined
  canAsk: boolean
}) {
  const qc = useQueryClient()
  const [refusal, setRefusal] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const ask = useMutation({
    mutationFn: (confirm: boolean) => api.validateSecret(vulnId, confirm),
    onSuccess: () => {
      setRefusal(null); setErr(null)
      void qc.invalidateQueries({ queryKey: ['vuln', vulnId] })
      void qc.invalidateQueries({ queryKey: ['vulns'] })
    },
    onError: (e) => {
      if (e instanceof ApiError && e.status === 403) setRefusal(e.message)
      else setErr(String(e))
    },
  })
  const st = detail?.status ?? 'not_run'
  const c = SECRET_VALIDATION_COLOR[st] ?? neon.muted
  return (
    <Box>
      <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10.5,
                        letterSpacing: '0.16em', color: neon.red, mb: 0.75 }}>
        LIVE VALIDATION
      </Typography>
      <Stack direction="row" spacing={1}
        sx={{ alignItems: 'center', flexWrap: 'wrap', gap: 1 }}>
        <Box sx={{ px: 1, py: 0.25, borderRadius: 0.5, fontSize: 12,
                   color: c, background: alpha(c, 0.12),
                   border: `1px solid ${alpha(c, 0.5)}` }}>
          {SECRET_VALIDATION_LABEL[st] ?? st}
        </Box>
        {canAsk && st !== 'pending' && (
          <Button size="small" variant="outlined" disabled={ask.isPending}
            onClick={() => ask.mutate(false)}
            sx={{ color: neon.cyan, borderColor: alpha(neon.cyan, 0.4),
                  fontSize: 11.5 }}>
            {ask.isPending ? 'Queuing…' : st === 'not_run' ? 'Validate' : 'Validate again'}
          </Button>
        )}
      </Stack>
      {detail?.validator && (
        <Typography sx={{ fontSize: 11.5, color: neon.muted, mt: 0.5 }}>
          {`by ${detail.validator}`}
          {detail.contacted.length > 0 && `, contacting ${detail.contacted.join(', ')}`}
          {detail.validated_at && ` · ${new Date(detail.validated_at).toLocaleString()}`}
        </Typography>
      )}
      {detail?.message && (
        <Typography sx={{ fontSize: 11.5, color: neon.muted }}>{detail.message}</Typography>
      )}
      {detail?.requested_by && (
        <Typography sx={{ fontSize: 11, color: alpha(neon.muted, 0.8) }}>
          {`last asked for by ${detail.requested_by}`}
        </Typography>
      )}
      {refusal && (
        <Alert severity="warning" sx={{ mt: 1, fontSize: 12 }}
          action={canAsk ? (
            <Button size="small" color="inherit" disabled={ask.isPending}
              onClick={() => ask.mutate(true)}>
              Client permits — validate
            </Button>
          ) : undefined}>
          {refusal}
        </Alert>
      )}
      {err && (
        <Typography sx={{ fontSize: 11, color: neon.red, mt: 0.5 }}>{err}</Typography>
      )}
      <Typography sx={{ fontSize: 11, color: neon.muted, mt: 0.5 }}>
        A Ghost asks the key's issuer, GET only, at that provider's one fixed
        host. The value is never shown here.
      </Typography>
    </Box>
  )
}

export function VulnModal({ id, onClose, onHost }: {
  id: number | null
  onClose: () => void
  /** Jump to a host from the occurrences list. Takes the project too,
   *  because the host modal is keyed on both and the same hostname can
   *  exist in more than one engagement. */
  onHost?: (project: string, host: string) => void
}) {
  const qc = useQueryClient()
  const { canWrite } = useAuth()
  // The reason being typed for a verdict. Keyed by finding so a modal
  // reopened on another finding does not carry the last one's draft.
  const [noteDraft, setNoteDraft] = useState<{ id: number | null; text: string }>(
    { id: null, text: '' })
  const triageNote = noteDraft.id === id ? noteDraft.text : ''
  // The verdict, optimistically (#552), through the same path as every
  // other triage control in the view: the select moves on the pick,
  // the save follows, and a refusal puts it back with an alert. The
  // note goes with it and is cleared only once the server has it.
  const opt = useOptimistic()
  const markTriage = useMarkTriage()
  const mark = (triage: string, note?: string) => {
    if (id == null) return
    void markTriage([id], triage, {
      note,
      onSuccess: (r) => {
        if (!r.refused?.length) setNoteDraft({ id, text: '' })
      },
    })
  }
  const triagePending = id != null && opt.pending(triageKey(id))
  // Removing from the database is offered only once a person has
  // concluded the finding is not real — false positive or verified
  // benign. A true positive still needs its evidence, and an
  // untriaged row is one nobody has judged yet. The confirm dialog
  // sits in front because the row is gone from every table, export
  // and report afterwards; proofs are kept (the server nulls their
  // link) as evidence it was real.
  const [confirmingDelete, setConfirmingDelete] = useState(false)
  const del = useMutation({
    mutationFn: () => api.deleteVuln(id as number),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['vulns'] })
      void qc.invalidateQueries({ queryKey: ['vuln', id] })
      onClose()
    },
  })
  // Changing severity: a person's judgement about how bad it is,
  // independent of what the scanner reported. Optimistic (#552), and
  // reconciled to the severity the server returns.
  const setSeverity = useSetSeverity()

  const { data, isLoading, error } = useQuery({
    queryKey: ['vuln', id],
    queryFn: () => api.vuln(id as number),
    enabled: id != null,
  })

  //: Writing a proof: a model composes a nuclei template for this
  //: finding and a Ghost runs it. Refused with a 409 naming the
  //: missing half when either is absent -- a proof that silently
  //: never validates reads exactly like one that failed.
  const [pocSaid, setPocSaid] = useState<
    { ok: boolean; text: string } | null>(null)
  const poc = useMutation({
    mutationFn: () => api.buildPoc(data!.project_code, id as number),
    onSuccess: (r) => {
      setPocSaid({ ok: true, text:
        `Proof queued against ${r.target_url}. It will read “PoC created, `
        + `not validated” until a Ghost runs it.` })
      void qc.invalidateQueries({ queryKey: ['vuln', id] })
      void qc.invalidateQueries({ queryKey: ['pocs'] })
    },
    onError: (e) => setPocSaid({ ok: false,
      text: (e as Error).message || 'the proof could not be written' }),
  })

  const sev = (s: string) => SEVERITY_COLOR[s] ?? neon.muted
  const shownSev = data ? opt.value(severityKey(data.id), data.severity) : 'info'
  const shownTriage = data
    ? opt.value(triageKey(data.id), data.triage ?? 'needs_investigating')
    : 'needs_investigating'

  return (
    <>
    <Dialog open={id != null} onClose={onClose} maxWidth="lg" fullWidth
      slotProps={{ paper: { sx: {
        backgroundColor: alpha(neon.paper, 0.98), backgroundImage: 'none',
        border: `1px solid ${alpha(neon.cyan, 0.45)}`,
      } } }}>
      <DialogTitle sx={{ pr: 6 }}>
        <Stack direction="row" spacing={1.25} sx={{
          alignItems: "flex-start"
        }}>
          {data && (
            <Tooltip title={data.severity_source === 'operator'
                ? 'Set by a person — the next import will not change it'
                : 'As the scanner reported it'}>
            <Select size="small" variant="standard" disableUnderline
              value={shownSev}
              disabled={!canWrite(data.project_code)}
              onChange={(e) => void setSeverity(data.id, e.target.value)}
              data-severity-source={data.severity_source ?? 'scanner'}
              sx={{
                mt: 0.25, fontSize: 10, fontWeight: 700, letterSpacing: '0.08em',
                textTransform: 'uppercase', color: sev(shownSev),
                '& .MuiSelect-select': { py: 0, px: 0.75 },
                bgcolor: alpha(sev(shownSev), 0.18),
                border: `1px solid ${alpha(sev(shownSev), 0.6)}`,
                borderRadius: 1, height: 20, minWidth: 72,
              }}>
              {(['critical', 'high', 'medium', 'low', 'info'] as const).map((s) => (
                <MenuItem key={s} value={s} sx={{ fontSize: 11, color: sev(s) }}>{s}</MenuItem>
              ))}
            </Select>
            </Tooltip>
          )}
          <Typography sx={{
            fontFamily: `'Orbitron', sans-serif`, fontSize: 14, fontWeight: 700,
            letterSpacing: '0.06em', color: neon.text,
            textShadow: glow(neon.cyan, 0.3), flex: 1, wordBreak: 'break-word',
          }}>
            {data?.title ?? (isLoading ? 'loading…' : 'finding')}
          </Typography>
        </Stack>
        <IconButton onClick={onClose} size="small"
          sx={{ position: 'absolute', top: 10, right: 10, color: neon.muted }}>
          <CloseIcon sx={{ fontSize: 18 }} />
        </IconButton>
      </DialogTitle>

      <DialogContent dividers sx={{ borderColor: alpha(neon.purple, 0.3) }}>
        {isLoading && (
          <Box sx={{ display: 'grid', placeItems: 'center', py: 6 }}>
            <CircularProgress size={22} sx={{ color: neon.cyan }} />
          </Box>
        )}
        {error && (
          <Typography sx={{ fontSize: 12.5, color: neon.red }}>
            {(error as Error).message}
          </Typography>
        )}

        {data && (
          <Stack spacing={2.5}>
            <Stack
              direction="row"
              spacing={2}
              sx={{
                flexWrap: "wrap",
                rowGap: 1
              }}>
              {([
                ['status', data.status],
                ['first seen on', data.host],
                ['port', data.port ? `${data.port}/${data.protocol ?? 'tcp'}` : '—'],
                ...(data.file_path
                  ? [['location', `${data.file_path}${data.line_number ? `:${data.line_number}` : ''}`]]
                  : []),
                ['identifier', data.external_id ?? '—'],
                ['engagement', data.project_code],
              ] as const).map(([k, v]) => (
                <Box key={k}>
                  <Typography sx={{ fontSize: 10, letterSpacing: '0.14em',
                                    color: neon.muted, textTransform: 'uppercase' }}>
                    {k}
                  </Typography>
                  <Typography sx={{ fontFamily: `'Share Tech Mono', monospace`,
                                    fontSize: 12.5, color: neon.text }}>
                    {v}
                  </Typography>
                </Box>
              ))}
            </Stack>

            <Divider sx={{ borderColor: alpha(neon.purple, 0.25) }} />

            {/* The same verdict control as the table, so a finding
                opened for a closer look can be marked without going
                back to it -- which is where most of them are
                actually judged. */}
            <Box>
              <Typography sx={{ fontFamily: `'Orbitron', sans-serif`,
                                fontSize: 10.5, letterSpacing: '0.16em',
                                color: neon.cyan, mb: 0.75 }}>
                TRIAGE
              </Typography>
              <TextField select size="small"
                value={shownTriage}
                disabled={!canWrite(data.project_code)}
                onChange={(e) => mark(e.target.value,
                                      triageNote.trim() || undefined)}
                sx={{ minWidth: 220 }}>
                {TRIAGE.map((t) => (
                  <MenuItem key={t.value} value={t.value}
                    sx={{ fontSize: 12.5, color: t.color }}>{t.label}</MenuItem>
                ))}
              </TextField>
              <Typography sx={{ fontSize: 11, color: neon.muted, mt: 0.5 }}>
                What a person concluded. Separate from Status, which is
                what has been done about it.
              </Typography>
              {/* Why, who and when (#533). The reason is what lets a
                  reviewer tell "verified safe" from "untested by policy"
                  without re-testing it. */}
              {data.triage_note && (
                <Typography sx={{ fontSize: 12.5, mt: 1, whiteSpace: 'pre-wrap',
                                  wordBreak: 'break-word' }}>
                  {data.triage_note}
                </Typography>
              )}
              {data.triage_by && (
                <Typography sx={{ fontSize: 11, color: neon.muted, mt: 0.5 }}>
                  {data.triage_note ? 'Noted' : 'Set'} by {data.triage_by}
                  {data.triage_at ? ` · ${new Date(data.triage_at).toLocaleString()}` : ''}
                  {data.triage_note ? '' : ' · no reason given'}
                </Typography>
              )}
              {canWrite(data.project_code) && (
                <Stack direction="row" spacing={1} sx={{ mt: 1, alignItems: 'flex-start' }}>
                  <TextField size="small" fullWidth multiline maxRows={4}
                    placeholder="Why? (sent with a verdict change, or saved alone)"
                    value={triageNote}
                    onChange={(e) => setNoteDraft({ id, text: e.target.value })}
                    slotProps={{ htmlInput: { maxLength: 4000 } }} />
                  <Button size="small" variant="outlined"
                    disabled={triagePending || !triageNote.trim()}
                    onClick={() => mark(shownTriage, triageNote.trim())}
                    sx={{ textTransform: 'none', fontSize: 12.5, whiteSpace: 'nowrap' }}>
                    Save note
                  </Button>
                </Stack>
              )}
            </Box>

            {/* Removing the row itself. Offered only once the verdict
                says the finding is not real — a true positive still
                needs its evidence, and an untriaged row is one nobody
                has judged yet. The confirm dialog sits in front
                because afterwards the row is gone from every table,
                export and report; proofs are kept (the server nulls
                their link) as evidence it was real. */}
            {(shownTriage === 'false_positive' || shownTriage === 'verified_benign')
             && canWrite(data.project_code) && (
              <Box>
                <Button size="small" variant="outlined" color="error"
                  // Not while a verdict is still unconfirmed: removal is
                  // offered on the strength of that verdict.
                  disabled={del.isPending || triagePending}
                  onClick={() => setConfirmingDelete(true)}
                  startIcon={<DeleteIcon sx={{ fontSize: 14 }} />}
                  sx={{ textTransform: 'none', fontSize: 12.5 }}>
                  {del.isPending ? 'Removing…' : 'Remove from DB'}
                </Button>
                <Typography sx={{ fontSize: 11, color: neon.muted, mt: 0.5 }}>
                  Deletes this finding for good. Its proof, if any, is kept
                  and unlinked rather than destroyed.
                </Typography>
              </Box>
            )}

            {/* Proving it. Beside Triage because they answer adjacent
                questions -- "what do I think" and "can we show it" --
                and the second is evidence for the first. */}
            <Box>
              <Typography sx={{ fontFamily: `'Orbitron', sans-serif`,
                                fontSize: 10.5, letterSpacing: '0.16em',
                                color: neon.cyan, mb: 0.75 }}>
                PROOF
              </Typography>
              <Button size="small" variant="outlined"
                disabled={poc.isPending}
                onClick={() => { setPocSaid(null); poc.mutate() }}
                sx={{ textTransform: 'none', fontSize: 12.5,
                      color: neon.yellow,
                      borderColor: alpha(neon.yellow, 0.5) }}>
                {poc.isPending ? 'Writing…' : 'Create a PoC'}
              </Button>
              {pocSaid && (
                <Alert severity={pocSaid.ok ? 'success' : 'warning'}
                  variant="outlined" sx={{ fontSize: 11.5, mt: 1 }}
                  onClose={() => setPocSaid(null)}>
                  {pocSaid.text}
                </Alert>
              )}
              <Typography sx={{ fontSize: 11, color: neon.muted, mt: 0.5 }}>
                A model writes a nuclei template for this finding and a
                Ghost runs it against the host. Re-runnable, so the same
                check later answers whether it has been fixed. Needs a
                model configured and a Ghost online; it will say which is
                missing rather than queueing something that never runs.
              </Typography>
            </Box>

            {/* Formal verification: the status, the proof strength, and
                the verbatim evidence quotes it rests on. Beside Proof
                because the two answer the same question from different
                ends -- can we show it, and does the evidence hold. */}
            <VerificationPanel data={data} canWrite={canWrite(data.project_code)} />

            <Prose label="Description" text={data.description} />
            <IntelBacklinks target={data.target_id} finding={data.id} project={data.project_code} onFollow={onClose} />

            {/* Only for findings that carry one. Judged on the
                external_id rather than on a separate request: the
                secret scanners prefix theirs, and asking the server
                "is there a credential" for every finding would be a
                request per row to answer a question the id already
                answers. */}
            {/* Asked of the server, not guessed from the id. Judging
                by the `detect-secrets:` prefix offered Reveal on 92
                findings that predate secrets being kept, where
                pressing it returned an error -- a control that cannot
                do what it offers is worse than no control. */}
            {data.has_secret && <SecretField vulnId={data.id} />}
            {data.has_secret && (
              <SecretValidationField vulnId={data.id}
                detail={data.secret_validation_detail}
                canAsk={canWrite(data.project_code)} />
            )}
            <Prose label="Remediation" text={data.remediation} />
            {!data.description?.trim() && !data.remediation?.trim() && (
              <Typography sx={{ fontSize: 12.5, color: neon.muted }}>
                No description was recorded. That is a fact about the import,
                not about the finding — the tool may not have supplied one.
              </Typography>
            )}

            {/* What the last scan said about this, and on what
                basis. Above the affected systems because it changes
                how the whole finding should be read: "still there on
                14 hosts" and "nothing has looked since March" are
                different reports. */}
            <Box sx={{ p: 1.2, borderRadius: 1,
                       border: `1px solid ${alpha(
                         LIFECYCLE_COLOR[data.lifecycle] ?? neon.muted,
                         0.35)}` }}>
              <Stack direction="row" spacing={1}
                sx={{ alignItems: 'baseline', flexWrap: 'wrap' }}>
                <Typography sx={{ fontFamily: `'Orbitron', sans-serif`,
                                  fontSize: 10.5, letterSpacing: '0.16em',
                                  color: LIFECYCLE_COLOR[data.lifecycle]
                                         ?? neon.muted }}>
                  {(LIFECYCLE_LABEL[data.lifecycle]
                    ?? data.lifecycle).toUpperCase()}
                </Typography>
                {data.scanner && (
                  <Typography sx={{ fontSize: 11, color: neon.muted }}>
                    reported by {data.scanner}
                  </Typography>
                )}
              </Stack>
              {/* The sentence, always. `Resolved` is a claim about a
                  client's estate and a word on its own is not one a
                  reader can check. */}
              {data.lifecycle_why && (
                <Typography sx={{ fontSize: 11.5, color: neon.text, mt: 0.6 }}>
                  {data.lifecycle_why}.
                </Typography>
              )}
              {/* "The configuration changed" is a dead end without
                  this. It is the whole reason the manifest detail is
                  stored rather than only its hash. */}
              {data.configuration_changed?.length > 0 && (
                <Box sx={{ mt: 0.8 }}>
                  <Typography sx={{ fontSize: 10.5, color: neon.muted }}>
                    What changed between the run that found it and the run
                    that did not:
                  </Typography>
                  {data.configuration_changed.map((c, i) => (
                    <Typography key={i} sx={{ fontSize: 11.5,
                                              fontFamily: 'monospace',
                                              color: neon.yellow }}>
                      {c}
                    </Typography>
                  ))}
                </Box>
              )}
            </Box>

            <Divider sx={{ borderColor: alpha(neon.purple, 0.25) }} />

            <Box>
              <Stack
                direction="row"
                spacing={1}
                sx={{
                  alignItems: "baseline",
                  mb: 1
                }}>
                <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10.5,
                                  letterSpacing: '0.16em', color: neon.pink }}>
                  AFFECTED SYSTEMS
                </Typography>
                <Typography sx={{ fontSize: 11.5, color: neon.text }}>
                  {data.occurrences.length}
                </Typography>
                <Tooltip title={
                  data.grouped_by === 'title'
                    ? 'This finding carries no identifier, so hosts were matched '
                      + 'on the exact title within this engagement.'
                    : `Hosts were matched on ${data.grouped_by}.`}>
                  <Typography sx={{ fontSize: 10.5, color: neon.muted,
                                    borderBottom: `1px dotted ${alpha(neon.muted, 0.6)}`,
                                    cursor: 'help' }}>
                    grouped by {data.grouped_by.startsWith('external_id')
                      ? 'identifier' : 'title'}
                  </Typography>
                </Tooltip>
              </Stack>

              <Box sx={{ maxHeight: 320, overflow: 'auto',
                         border: `1px solid ${alpha(neon.purple, 0.25)}`, borderRadius: 1 }}>
                <Table size="small" stickyHeader>
                  <TableHead>
                    <TableRow>
                      {['Host', 'Port', 'Severity', 'Status'].map((h) => (
                        <TableCell key={h} sx={{
                          fontFamily: `'Orbitron', sans-serif`, fontSize: 10,
                          letterSpacing: '0.12em', color: neon.cyan,
                          backgroundColor: neon.paper,
                          borderBottom: `1px solid ${alpha(neon.cyan, 0.35)}`,
                        }}>{h.toUpperCase()}</TableCell>
                      ))}
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {data.occurrences.map((o) => (
                      <TableRow key={o.id} hover>
                        <TableCell sx={{ fontFamily: `'Share Tech Mono', monospace`,
                                         fontSize: 12, color: neon.text,
                                         borderColor: alpha(neon.purple, 0.15) }}>
                          {onHost
                            ? <Link component="button" onClick={() => onHost(o.project_code, o.host)}
                                sx={{ color: neon.cyan, fontSize: 12,
                                      fontFamily: `'Share Tech Mono', monospace`,
                                      textAlign: 'left' }}>
                                {o.host}
                              </Link>
                            : o.host}
                        </TableCell>
                        <TableCell sx={{ fontFamily: `'Share Tech Mono', monospace`,
                                         fontSize: 12, color: neon.muted,
                                         borderColor: alpha(neon.purple, 0.15) }}>
                          {o.port ? `${o.port}/${o.protocol ?? 'tcp'}` : '—'}
                        </TableCell>
                        <TableCell sx={{ fontSize: 11.5, color: sev(o.severity),
                                         borderColor: alpha(neon.purple, 0.15) }}>
                          {o.severity}
                        </TableCell>
                        <TableCell sx={{ fontSize: 11.5,
                                         color: o.status === 'open' ? neon.yellow : neon.muted,
                                         borderColor: alpha(neon.purple, 0.15) }}>
                          {o.status}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Box>
            </Box>
          </Stack>
        )}
      </DialogContent>
    </Dialog>

    {confirmingDelete && (
      <Dialog open onClose={() => !del.isPending && setConfirmingDelete(false)}>
        <DialogTitle sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 14,
                             letterSpacing: '0.12em', color: neon.text }}>
          REMOVE FINDING
        </DialogTitle>
        <DialogContent sx={{ p: 2.5, minWidth: 380 }}>
          <Typography sx={{ fontSize: 13, color: neon.text, mb: 1 }}>
            This finding is marked{' '}
            {data?.triage === 'false_positive' ? 'False positive' : 'Verified benign'}
            . Removing it deletes the row from the database — it will no longer
            appear in tables, exports or reports.
          </Typography>
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            The proof of concept, if one exists, is kept and unlinked rather
            than destroyed. This cannot be undone.
          </Typography>
        </DialogContent>
        <DialogActions sx={{ px: 2.5, pb: 2 }}>
          <Button size="small" onClick={() => setConfirmingDelete(false)}
            disabled={del.isPending}
            sx={{ textTransform: 'none', color: neon.muted }}>
            Keep it
          </Button>
          <Button size="small" variant="contained" color="error"
            disabled={del.isPending}
            onClick={() => del.mutate()}
            startIcon={del.isPending
              ? <CircularProgress size={12} />
              : <DeleteIcon sx={{ fontSize: 14 }} />}>
            {del.isPending ? 'Removing…' : 'Remove'}
          </Button>
        </DialogActions>
      </Dialog>
    )}
    </>
  );
}
