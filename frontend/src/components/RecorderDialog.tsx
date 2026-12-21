import { useCallback, useEffect, useMemo, useReducer, useRef, useState } from 'react'
import {
  Alert, Box, Button, Checkbox, Chip, CircularProgress, Dialog, DialogActions,
  DialogContent, DialogTitle, FormControlLabel, FormHelperText, MenuItem,
  Stack, TextField, ToggleButton, ToggleButtonGroup, Tooltip, Typography, alpha,
} from '@mui/material'
import { useQueryClient } from '@tanstack/react-query'
import { api, ApiError, type TestAccount } from '../lib/api'
import {
  INITIAL, NO_DESKTOP, ORIGIN_HELP, PHASE_LABEL, TLS_WARNING, canCancel,
  canFinish, finishHint, isLive, normaliseOrigin, originProblem, phaseNote,
  asServerFrame, recordingCaptureSummary, reduce, savedRecordingId,
  viewerOffer, viewerWarning,
  type Job, type Purpose, type Rec, type SavedRecording,
} from '../lib/recorder'
import { NativeDesktop } from './NativeDesktop'
import { DesktopPlaceholder } from './DesktopPlaceholder'
import { neon, glow } from '../theme'

function stopControl(socket: WebSocket, token?: string) {
  socket.onmessage = null
  socket.onerror = null
  const stop = () => {
    if (socket.readyState !== WebSocket.OPEN) return
    if (token) socket.send(JSON.stringify({ t: 'auth', token }))
    socket.send(JSON.stringify({ t: 'stop' }))
    socket.close()
  }
  if (socket.readyState === WebSocket.CONNECTING) {
    const timer = window.setTimeout(() => socket.close(), 5000)
    socket.onclose = () => window.clearTimeout(timer)
    socket.onopen = stop
  } else {
    socket.onclose = null
    stop()
  }
}

/** Record a trace in Chromium. The control socket carries status and counts;
 *  the authenticated desktop socket carries the viewer's RFB stream. */
export function RecorderDialog({
  project, open, onClose, onSaved, initialOrigin, account, existing, slotProps,
}: {
  project: string
  open: boolean
  onClose: () => void
  onSaved: (receipt: SavedRecording, openRecordings: boolean) => void
  /** Prefilled from the target the operator came from, when there is one. */
  initialOrigin?: string
  /** An account to record a sign-in for: origin, label and TLS are THEIRS. */
  account?: TestAccount
  /** Every live account, for the "existing account" choice. */
  existing?: TestAccount[]
  /** Passed through to the Dialog's slots. Present for a caller that has
   *  to render it without a portal (a string render has no `document`). */
  slotProps?: Record<string, Record<string, unknown>>
}) {
  const qc = useQueryClient()
  const [rec, dispatch] = useReducer(reduce, INITIAL)
  const [origin, setOrigin] = useState('')
  const [purpose, setPurpose] = useState<Purpose>('signin')
  const [label, setLabel] = useState('')
  /** '' means "no existing account"; otherwise the id as a string, which
   *  is what a Select holds without fighting the number. */
  const [accountPick, setAccountPick] = useState('')
  const [allowTls, setAllowTls] = useState(false)
  /** The label the job was started with. An unnamed recording is started
   *  with a name derived from its purpose and origin, and that name is
   *  what Finish will store -- so the form and Finish must be looking at
   *  the same string, or Finish refuses a recording that already has one. */
  const control = useRef<{ socket: WebSocket; token: string } | null>(null)
  const [fixedAccount, setFixedAccount] = useState(account)
  const [recordingPlan, setRecordingPlan] = useState<{ label: string; kind: Purpose; allowTls: boolean } | null>(null)
  const live = isLive(rec)
  // Read in an effect, not during render: `window` is not part of React's
  // render, and the first version of this read it inline -- which threw
  // anywhere without one (a test renderer), and threw away the whole
  // dialog with it. `null` means "not known yet", which draws no warning
  // rather than a wrong one.
  const [secure, setSecure] = useState<boolean | null>(null)
  useEffect(() => { setSecure(window.isSecureContext !== false) }, [])

  const picked = useMemo(
    () => existing?.find((a) => String(a.id) === accountPick) ?? null,
    [existing, accountPick])

  // The origin a recording is FOR, and the label that goes with it. A
  // sign-in on an existing account takes both from the account, because
  // the server refuses a recording whose origin is not the account's.
  const chosen = fixedAccount ?? picked
  const forOrigin = chosen ? chosen.origin : origin
  const forTls = recordingPlan?.allowTls ?? (chosen ? chosen.allow_invalid_tls === true : allowTls)
  const forPurpose: Purpose = recordingPlan?.kind ?? (chosen ? 'signin' : purpose)
  // While recording, the name is settled; before that it is what is typed.
  const forLabel = recordingPlan?.label ?? label

  const problem = originProblem(forOrigin)

  const originOk = chosen ? true : problem === null

  const cancelledAt = useRef(0)
  const finishedVia = useRef<number | null>(null)
  const finishAcknowledged = useRef(false)
  const stopRecording = useCallback(() => {
    cancelledAt.current += 1
    const current = control.current
    control.current = null
    if (current) stopControl(current.socket,
      current.socket.readyState === WebSocket.CONNECTING ? current.token : undefined)
  }, [])

  useEffect(() => {
    dispatch({ t: 'reset' })
    setRecordingPlan(null)
    setFixedAccount(account)
    setOrigin(account?.origin ?? initialOrigin ?? '')
    setLabel(account?.label ?? '')
    setPurpose('signin')
    setAccountPick('')
    setAllowTls(false)
    return stopRecording
    // Snapshot the selection when the dialog opens or changes project.
    // Live account-list refreshes must not change the recording in progress.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, project, stopRecording])

  const reconcile = useCallback(() => {
    void qc.invalidateQueries({ queryKey: ['test-accounts', project] })
  }, [qc, project])

  const begin = async () => {
    const o = normaliseOrigin(forOrigin)
    if (!o) { dispatch({ t: 'start-failed', detail: 'The origin is not usable.' }); return }
    if (!forLabel.trim() && !chosen) {
      dispatch({ t: 'start-failed', detail: 'Give the account a name first.' })
      return
    }
    // Keep the launch metadata stable across account-list refreshes.
    const name = forLabel.trim() || `${forPurpose} on ${o}`
    setRecordingPlan({ label: name, kind: forPurpose, allowTls: forTls })
    const attemptAt = cancelledAt.current
    dispatch({ t: 'start' })
    try {
      const r = await api.startRecording(project, {
        origin: o,
        kind: forPurpose,
        label: name,
        account_id: chosen?.id,
        allow_invalid_tls: forTls,
      })
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
      const s = new WebSocket(`${proto}//${window.location.host}${r.ws_path}`)
      if (cancelledAt.current !== attemptAt) {
        stopControl(s, r.token)
        return
      }
      const of = r.job
      finishedVia.current = null
      finishAcknowledged.current = false
      let said = ''
      let sawHello = false
      dispatch({ t: 'started', job: r })
      control.current = { socket: s, token: r.token }
      s.onopen = () => {
        dispatch({ t: 'socket-open', of })
        s.send(JSON.stringify({ t: 'auth', token: r.token }))
      }
      s.onmessage = (ev) => {
        if (typeof ev.data !== 'string') return
        let m: unknown
        try { m = JSON.parse(ev.data) } catch { return }
        const kind = (m as { t?: unknown } | null)?.t
        if (kind === 'hello') sawHello = true
        if (kind === 'error') {
          const d = (m as { detail?: unknown }).detail
          if (typeof d === 'string') said = d
        }
        const frame = asServerFrame(m)
        if (!frame) return
        if (frame.t === 'finish_ack') finishAcknowledged.current = true
        dispatch({ t: 'server', of, msg: frame })
        if (frame.t === 'saved') reconcile()
      }
      s.onclose = (ev) => {
        const asked = finishedVia.current === of
        if (control.current?.socket !== s) return
        control.current = null
        dispatch({ t: 'socket-closed', of, why: ev.reason, says: said, asked,
          sawHello })
        // The answer to "was it stored" is not in the close code for an
        // unknown ending; the account list is the one surface that has it.
        if (asked) reconcile()
      }
    } catch (e) {
      if (cancelledAt.current === attemptAt) {
        setRecordingPlan(null)
        dispatch({ t: 'start-failed', detail: e instanceof ApiError ? e.message : 'Could not open the recording.' })
      }
    }
  }

  const finish = () => {
    const socket = control.current?.socket
    if (!canFinish(rec, forLabel) || !recordingPlan || socket?.readyState !== WebSocket.OPEN) return
    // The server waits for trace_end before sealing the native trace.
    if (!finishAcknowledged.current) socket.send(JSON.stringify({ t: 'finish' }))
    finishedVia.current = rec.job?.job ?? null
    socket.send(JSON.stringify({ t: 'save', label: recordingPlan.label, kind: recordingPlan.kind }))
    dispatch({ t: 'finish' })
  }

  const cancel = () => {
    stopRecording()
    dispatch({ t: 'cancel' })
  }

  const receipt = rec.saved && {
    ...rec.saved,
    recording_id: rec.saved.recording_id ?? rec.job?.job,
    recording_kind: rec.saved.recording_kind ?? recordingPlan?.kind,
    label: rec.saved.label ?? recordingPlan?.label,
  }
  const leaveSaved = (openRecordings: boolean) => {
    if (!receipt) return
    onSaved(receipt, openRecordings)
    onClose()
  }
  const close = () => {
    if (live) return
    if (receipt) leaveSaved(false)
    else onClose()
  }

  const openViewer = () => dispatch({ t: 'open-viewer' })

  const tlsChip = forTls
    ? <Tooltip title="This account accepts any certificate from its origin"><Chip size="small" label="TLS checks off" sx={chipStyle(neon.orange)} /></Tooltip>
    : null
  const warn = secure === null ? null : viewerWarning(secure)

  return (
    <Dialog open={open} onClose={close} maxWidth={receipt ? 'sm' : 'xl'} fullWidth
      // A dialog tall enough for a browser needs a definite height, not
      // "as tall as its content": the viewer is a flex child and sizes to
      // it. `slotProps` is merged rather than replaced because a caller
      // may pass `root` to avoid the portal -- see test/render.test.tsx.
      slotProps={{ ...slotProps, paper: { sx: { height: receipt ? 'auto' : '92vh' } } }}>
      <DialogTitle sx={{ display: 'flex', alignItems: 'center', gap: 1, pb: 1 }}>
        {chosen ? `Record a sign-in for ${chosen.label}` : 'Record a test account'}
        <Box sx={{ flex: 1 }} />
        {tlsChip}
        <Chip size="small" label={PHASE_LABEL[rec.phase]} sx={phaseChip(rec)} />
      </DialogTitle>

      <DialogContent sx={{ display: 'flex', flexDirection: 'column', minHeight: 0, gap: 1.5 }}>
        {rec.error && (
          <Alert severity={rec.phase === 'lost' ? 'warning' : 'error'}
            onClose={() => dispatch({ t: 'dismiss-error' })}>
            {rec.error}
            {rec.phase === 'lost' && (
              <Box sx={{ mt: 0.5 }}>
                <Button size="small" onClick={reconcile}>Check the accounts below</Button>
              </Box>
            )}
          </Alert>
        )}
        {rec.note && rec.phase !== 'cancelled' && (
          <Alert severity="info">{rec.note}</Alert>
        )}

        {rec.phase === 'form' && (
          <Stack spacing={1.5} sx={{ maxWidth: 760 }}>
            <Typography sx={{ color: neon.muted, fontSize: 12.5 }}>
              Sign up or sign in to the application in a real browser on a
              Ghost. Click and type in it exactly as you would in a tab: the
              browser captures a trace as you go. The saved trace is sealed and can
              contain sensitive application data.
            </Typography>
            <ToggleButtonGroup size="small" exclusive value={purpose}
              disabled={!!fixedAccount}
              onChange={(_, v: Purpose | null) => {
                if (!v) return
                setPurpose(v)
                if (v === 'signup') setAccountPick('')
              }}>
              <ToggleButton value="signup">Sign up — creates the account</ToggleButton>
              <ToggleButton value="signin">Sign in — an account that exists</ToggleButton>
            </ToggleButtonGroup>
            {purpose === 'signin' && (
              <TextField select size="small" label="Existing account"
                value={accountPick}
                onChange={(e) => {
                  setAccountPick(e.target.value)
                  const a = existing?.find((x) => String(x.id) === e.target.value)
                  if (a) { setOrigin(a.origin); setLabel(a.label) }
                }}
                helperText={picked
                  ? 'The recording keeps this account’s origin and certificate setting.'
                  : 'Choose the account this sign-in is for, so it can be renewed. '
                    + 'Choose “Not listed yet” to record a sign-in for a new entry.'}>
                <MenuItem value=""><em>Not listed yet</em></MenuItem>
                {(existing ?? []).filter((a) => !a.retired_at).map((a) => (
                  <MenuItem key={a.id} value={String(a.id)}>{a.label} — {a.origin}</MenuItem>
                ))}
              </TextField>
            )}
            <TextField
              size="small" label="Application origin" value={forOrigin}
              onChange={(e) => setOrigin(e.target.value)}
              disabled={!!chosen}
              placeholder="https://app.acme.example"
              error={!originOk}
              helperText={chosen
                ? 'Fixed to the account’s own origin.'
                : problem ? ORIGIN_HELP[problem]
                  : 'The recording stays on this origin.'}
            />
            <TextField size="small" label="Account name" value={forLabel}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="e.g. ACME customer portal — test user 2"
              helperText="How this account is listed afterwards. Not the username."
              autoFocus={!chosen}
            />
            <Box>
              <FormControlLabel
                control={<Checkbox size="small" checked={forTls} disabled={!!chosen}
                  onChange={(e) => setAllowTls(e.target.checked)} />}
                label={<span>Accept an invalid TLS certificate from this origin</span>}
              />
              <FormHelperText sx={{ ml: 4, mt: -0.5, maxWidth: 700, color: forTls ? neon.orange : undefined }}>
                {chosen
                  ? 'This account already has a certificate setting; change it from its row below.'
                  : forTls ? TLS_WARNING : 'Off. Leave it off unless this application’s certificate is one Chromium would refuse.'}
              </FormHelperText>
            </Box>
          </Stack>
        )}

        {receipt && (
          <Alert severity="success" role="status" sx={{ alignItems: 'flex-start' }}>
            <Typography variant="h6">Recording #{receipt.recording_id} saved</Typography>
            <Typography>{receipt.recording_kind === 'signup' ? 'Sign up' : 'Sign in'} · {receipt.label}</Typography>
            <Typography>{recordingCaptureSummary(receipt)}</Typography>
            {receipt.has_trace && receipt.recording_kind === 'signin' && (
              <Typography variant="body2" sx={{ mt: 1 }}>
                The trace is stored. Open recordings to inspect it or prepare and test a reusable sign-in.
              </Typography>
            )}
          </Alert>
        )}
        {rec.phase === 'saving' && (
          <Alert severity="info" role="status" icon={<CircularProgress size={20} />}>
            <strong>Finishing recording…</strong> Waiting for the Ghost to send the final trace. Keep this dialog open until Oddjob confirms it was saved.
          </Alert>
        )}
        {rec.phase !== 'form' && !receipt && (
          <>
            <Typography sx={{ color: neon.muted, fontSize: 12 }}>
              {phaseNote(rec, forPurpose)}
            </Typography>
            {warn && rec.phase !== 'saved' && rec.phase !== 'cancelled' && (
              <Alert severity="warning" sx={{ py: 0 }}>{warn}</Alert>
            )}
            <Box sx={{ display: 'flex', flexDirection: { xs: 'column', md: 'row' }, gap: 2, flex: 1, minHeight: 0 }}>
              <DesktopPane rec={rec} job={rec.job} asked={rec.viewerAsked}
                onOpen={openViewer}
                onReady={() => dispatch({ t: 'viewer-ready' })}
                onLost={(why, rfb, refused) =>
                  dispatch({ t: 'viewer-lost', detail: why, rfb, refused })}
              />
              <TracePane rec={rec} />
            </Box>
          </>
        )}
      </DialogContent>

      <DialogActions sx={{ px: 3, pb: 2, gap: 1 }}>
        {rec.phase === 'form' ? (
          <>
            <Box sx={{ flex: 1 }} />
            <Button onClick={onClose}>Close</Button>
            <Button variant="contained" onClick={begin}
              disabled={!originOk || (!chosen && !forLabel.trim())}
              sx={{ textShadow: glow(neon.green, 0.4) }}>
              Open browser
            </Button>
          </>
        ) : receipt ? (
          <>
            <Button onClick={close}>Done</Button>
            {savedRecordingId(receipt) !== null && (
              <Button variant="contained" onClick={() => leaveSaved(true)}>Open recordings</Button>
            )}
          </>
        ) : (
          <>
            <Tooltip title={finishHint(rec, forLabel) ?? 'Store the recording and close the browser'}>
              <span>
                <Button variant="contained" color="success" onClick={finish}
                  disabled={!canFinish(rec, forLabel)}>
                  {rec.phase === 'saving' ? 'Saving recording…' : 'Finish recording'}
                </Button>
              </span>
            </Tooltip>
            <Tooltip title={live
              ? 'Close the browser and store nothing.'
              : 'Nothing left to cancel.'}>
              <span>
                <Button color="error" onClick={cancel} disabled={!canCancel(rec)}>
                  Cancel
                </Button>
              </span>
            </Tooltip>
            <Box sx={{ flex: 1 }} />
            <Button onClick={close} disabled={live}>
              Close
            </Button>
          </>
        )}
      </DialogActions>
    </Dialog>
  )
}

/** What the panel says when there is no desktop socket to show. Each of
 *  these is a different thing to do about it, which is why they are not
 *  one sentence. */
function closedWhy(phase: Rec['phase']): React.ReactNode {
  switch (phase) {
    case 'saved':
    case 'cancelled':
      return 'The browser has closed with the recording.'
    case 'saving':
      return 'The recording is being stored and the browser is closing.'
    case 'lost':
    case 'failed':
      return 'There is no browser to open: the recording has ended.'
    default:
      return 'Open the desktop to see and drive the browser. The trace keeps '
        + 'arriving whether it is open or not, so the panel can wait until '
        + 'you need the picture.'
  }
}

/** The picture, or why there is not one.
 *
 *  `NativeDesktop` is MOUNTED as soon as the desktop is asked for and
 *  stays mounted through connecting and connected. That is not a detail:
 *  nothing else can tell the dialog the viewer connected, so a pane that
 *  only rendered the viewer once `viewerReady` was true would be waiting
 *  for the component that tells it -- a spinner that never ends. The
 *  viewer shows its own "connecting" overlay until RFB says `connect`.
 *
 *  The key is the job, never `viewerReady` or any
 *  other value the viewer itself sets: a key that changes when the viewer
 *  connects remounts it on connect, which closes the socket it just
 *  connected on and asks for a second viewer the server refuses.
 */
function DesktopPane({ rec, job, asked, onOpen, onReady, onLost }: {
  rec: Rec
  job: Job | null
  asked: boolean
  onOpen: () => void
  onReady: () => void
  onLost: (why: string, rfb: boolean, refused?: string) => void
}) {
  const path = job?.desktop_ws_path
  // Opening it again is what "reopen" is for; opening it for the first
  // time is not offered once the recording has stopped or is finishing.
  const canOpen = rec.sawHello && !asked && (rec.phase === 'waiting' || rec.phase === 'desktop')
  const ended = rec.phase === 'saved' || rec.phase === 'cancelled'
    || rec.phase === 'saving' || rec.phase === 'lost' || rec.phase === 'failed'

  if (!job || !path) {
    return (
      <DesktopPlaceholder
        busy={!job || rec.phase === 'starting'}
        button={canOpen ? { label: 'Open desktop', onClick: onOpen } : undefined}>
        {!job || rec.phase === 'starting'
          ? 'Opening a browser on a Ghost…'
          : asked ? NO_DESKTOP : closedWhy(rec.phase)}
      </DesktopPlaceholder>
    )
  }
  if (asked && !ended) {
    // Asked for and not over: the viewer owns this panel, connecting or
    // connected. It draws its own overlay until RFB connects.
    return (
      <NativeDesktop key={job.job} wsPath={path}
        token={job.token} onReady={onReady} onLost={onLost} />
    )
  }
  // The recording is over, or the picture is gone. What is offered here
  // is decided by `viewerOffer`, not by this component: a reopen only
  // exists when a new RFB handshake is actually possible.
  const offer = viewerOffer(rec)
  return (
    <DesktopPlaceholder
      button={canOpen && offer.retry
        ? { label: rec.viewerAttempted ? 'Open desktop again' : 'Open desktop', onClick: onOpen }
        : undefined}>
      {ended ? closedWhy(rec.phase) : offer.hint}
    </DesktopPlaceholder>
  )
}

/** Live control frames carry counts only; trace contents stay on the server. */
function TracePane({ rec }: { rec: Rec }) {
  return (
    <Box sx={{ width: { xs: '100%', md: 240 }, flexShrink: 0 }}>
      <Typography variant="overline">Recorded trace</Typography>
      <Typography role="status" color="text.secondary">
        {rec.traceEvents} {rec.traceEvents === 1 ? 'event' : 'events'} captured
      </Typography>
      {rec.traceDropped > 0 && <Alert severity="warning">{rec.traceDropped} events omitted.</Alert>}
      <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
        Complete the flow in Chromium, then finish recording. An authorized agent can use a
        saved sign-in trace to derive a flow and validate it in a fresh browser.
      </Typography>
    </Box>
  )
}

function chipStyle(c: string) {
  return {
    height: 19, fontSize: 10, bgcolor: alpha(c, 0.14), color: c,
    border: `1px solid ${alpha(c, 0.5)}`,
  }
}

function phaseChip(r: Rec) {
  const c = r.phase === 'desktop' ? neon.green
    : r.phase === 'saved' ? neon.green
      : r.phase === 'failed' || r.phase === 'lost' ? neon.red
        : r.phase === 'cancelled' ? neon.muted : neon.yellow
  return chipStyle(c)
}
