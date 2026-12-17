/**
 * The pure half of the account recorder: what the operator may do next,
 * what a message from the server means, and what the stored recording says.
 *
 * `RecorderDialog.tsx` renders this and owns the sockets; everything that
 * could be silently wrong is decided here, where `test:logic` can assert
 * it without a browser. That split is deliberate: a recording is a
 * conversation with a live browser on a client's host, and a state
 * machine that only exists inside a component is a state machine nobody
 * tests.
 *
 * # Two sockets, and only one of them carries the picture
 *
 *   CONTROL  `ws_path`        JSON both ways. `auth` first; then `hello`,
 *                             `desktop_ready`, trace counts, `bye`, `saved`.
 *   VIEWER   `desktop_ws_path` `auth` first; the server answers `{t:'ready'}`
 *                             and from then on the socket carries nothing but
 *                             binary RFB. noVNC is handed that already-open
 *                             WebSocket; it never opens one of its own.
 *
 * Authentication is the app's, in the first JSON frame on each socket. The
 * RFB handshake behind it is `None` — the tunnel is already the
 * authenticated one — so nothing here disables a browser security control
 * to make that work. See `viewerWarning` for the one thing that is worth
 * saying out loud on a private HTTP deployment.
 */

export type OriginProblem =
  | 'empty' | 'not-a-url' | 'not-http' | 'has-userinfo' | 'has-path'
  | 'has-query'

/** Is this something we can record against, and if not, which part?
 *
 *  Mirrors `credsession.origin_of` on the server, but stricter on purpose:
 *  the server will normalise `https://app.acme.example/login` to its
 *  origin and record, and an operator who typed a path believes the
 *  recording starts there. Refusing a path here says so instead of
 *  quietly recording from somewhere else.
 */
export function originProblem(raw: string): OriginProblem | null {
  const v = raw.trim()
  if (!v) return 'empty'
  // A bad port makes the URL constructor throw, so that is `not-a-url`
  // here and 422 at the server. A valid non-default port is allowed and
  // kept by `normaliseOrigin`: an application on :8443 is an origin.
  let u: URL
  try { u = new URL(v) } catch { return 'not-a-url' }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return 'not-http'
  if (u.username || u.password) return 'has-userinfo'
  if (u.search || u.hash) return 'has-query'
  if (u.pathname !== '' && u.pathname !== '/') return 'has-path'
  return null
}

/** The origin we would send, or null. Normalised the way the server does:
 *  lowercased, no trailing slash, no default port. */
export function normaliseOrigin(raw: string): string | null {
  if (originProblem(raw) !== null) return null
  const u = new URL(raw.trim())
  const port = u.port && u.port !== (u.protocol === 'https:' ? '443' : '80')
    ? `:${u.port}` : ''
  return `${u.protocol}//${u.hostname.toLowerCase()}${port}`
}

export const ORIGIN_HELP: Record<OriginProblem, string> = {
  'empty': 'Enter the application’s address, starting with https://',
  'not-a-url': 'That is not a URL. It should look like https://app.acme.example',
  'not-http': 'Only http and https applications can be recorded.',
  'has-userinfo': 'Remove the username and password from the address: they '
    + 'would be sent to the application and stored in the browser’s history.',
  'has-path': 'Give the origin only. You navigate inside the browser once it '
    + 'opens, and that navigation is part of the recording.',
  'has-query': 'Give the origin only, without a query string or fragment.',
}

// ------------------------------------------------------------- the steps

/** One step a live browser produced. `fill` names its field and the value
 *  by NAME; the value itself is never in a step. */
export interface RecordedStep {
  kind: 'goto' | 'fill' | 'click' | 'press' | 'wait' | 'check' | 'capture' | 'human'
  url?: string
  selector?: string
  secret?: string
  expect?: string
  name?: string
  from?: string
  ms?: number
}

export interface Draft {
  steps: RecordedStep[]
  origins: string[]
  /** Value names the flow refers to that we hold nothing for yet. */
  need: string[]
  /** Value names we are holding, to be sealed at save. */
  have: string[]
}

export const EMPTY_DRAFT: Draft = { steps: [], origins: [], need: [], have: [] }

/** One line of the trace, in the operator's words. Never a value.
 *
 *  The point of this list is to answer "is it recording what I think it
 *  is" at a glance — so it says what was done ("filled the password
 *  field", "clicked Sign in") rather than repeating a CSS selector nobody
 *  reads.
 */
export function stepLine(s: RecordedStep): string {
  switch (s.kind) {
    case 'goto':
      return `went to ${pathOf(s.url ?? '') || s.url || 'a page'}`
    case 'fill':
      return `filled ${nameNote(s.secret) || 'a field'}`
    case 'click':
      return `clicked ${shortSelector(s.selector)}`
    case 'press':
      return `pressed ${s.selector || 'a key'}`
    case 'wait':
      return `waited ${s.ms ? `${s.ms} ms` : 'a moment'}`
    case 'check':
      return `expected ${s.expect || 'the signed-in marker'}`
    case 'capture':
      return `captured ${s.name || 'the session'}`
    case 'human':
      return 'typed by you in the browser'
  }
}

function pathOf(url: string): string {
  try {
    const u = new URL(url)
    return `${u.pathname}${u.search ? '?…' : ''}`
  } catch { return url }
}

/** `login.password` -> "the login password field". A dotted name is a
 *  convention, not a promise, so anything else is quoted back unchanged. */
function nameNote(name?: string): string {
  if (!name) return ''
  return `the ${name.replace(/[._]/g, ' ')} field`
}

/** The last piece of a selector, which is the part a person recognises.
 *  `#app > form > div:nth-child(2) > input[name=password]` is noise; the
 *  `input[name=password]` end of it is the answer. */
export function shortSelector(sel?: string): string {
  if (!sel) return 'something on the page'
  const parts = sel.split(/\s*>\s*|\s+/).filter(Boolean)
  const last = parts[parts.length - 1] ?? sel
  const m = /^([a-z0-9-]*)\[([a-z-]+)=["']?([^"'\]]+)["']?\]$/i.exec(last)
  if (m) return `${m[1] || 'element'} (${m[2]}=${m[3]})`
  return last.length > 42 ? `${last.slice(0, 40)}…` : last
}

// ------------------------------------------------------ what happens now

export type Purpose = 'signup' | 'signin'

export interface Job {
  job: number
  token: string
  origin: string
  agent_id: number
  ws_path: string
  /** Present once the backend serves a native desktop viewer. Absent is
   *  reported as such rather than papered over with a screenshot panel. */
  desktop_ws_path?: string | null
}

export interface SavedRecording {
  /** Always the job id, and distinct from the account: the trace belongs
   *  to the recording, the flow to the account (and an existing account
   *  keeps its own id). */
  recording_id?: number
  account_id?: number
  label?: string
  kind?: Purpose
  recording_kind?: Purpose
  trace_events?: number
  trace_dropped?: number
  /** Whether a native trace was sealed with it. False is a fact worth
   *  showing: the flow is there and the trace is not. */
  has_trace?: boolean
}

export type Phase =
  | 'form'         // nothing started
  | 'starting'     // POST /record in flight
  | 'waiting'      // job open, no browser attached yet
  | 'desktop'      // browser attached; viewer may or may not be ready
  | 'saving'       // finish sent, waiting for `saved`
  | 'saved'
  | 'cancelled'
  | 'lost'         // the control socket went away without `bye` or `saved`
  | 'failed'

export interface Rec {
  phase: Phase
  job: Job | null
  /** The desktop socket was opened and the server said `ready`. */
  viewerReady: boolean
  /** We asked for the viewer and it has not said `ready`. */
  viewerAsked: boolean
  error: string | null
  /** A sentence about the gap while the browser is not up, never an error. */
  note: string | null
  draft: Draft
  traceEvents: number
  traceDropped: number
  viewerAttempted: boolean
  /** Interactions the recorder saw but could not name. */
  dropped: string[]
  saved: SavedRecording | null
  /** `true` once the operator has been told what an abandoned recording
   *  leaves behind. Only read before `Finish`/`Cancel`. */
  answer?: string
  /** The job said it needs a person (an OTP, usually). */
  needsHuman: boolean
  /** The server's `hello` arrived: it accepted the token and opened the
   *  job. A close before this is a refusal, and says so. */
  sawHello: boolean
  /** The one-shot desktop was accepted, or the server refused attachment. */
  rfbSeen: boolean
}

export const INITIAL: Rec = {
  phase: 'form', job: null, viewerReady: false, viewerAsked: false,
  error: null, note: null, draft: EMPTY_DRAFT, dropped: [], saved: null,
  needsHuman: false, sawHello: false, rfbSeen: false,
  traceEvents: 0, traceDropped: 0, viewerAttempted: false,
}

/** Which job this attempt was, carried by every event that changes a
 *  phase. A message from an attempt whose socket has since been replaced
 *  must not move the new one's state — a `bye` from a cancelled recording
 *  arriving after "record again" would otherwise cancel that one too.
 *  `null` matches anything, which is what the operator's own actions send
 *  when they mean "whatever is in front of me". */
type Of = { of?: number }

export type Event = Of & (
  | { t: 'start' } // the POST was sent
  | { t: 'started'; job: Job } // the POST was accepted
  | { t: 'start-failed'; detail: string }
  | { t: 'socket-open' }
  | { t: 'socket-failed'; detail: string }
  /** The control socket closed. `why` is `event.reason` when the server
   *  closed with one (a refusal is 1008 with a sentence), and `says` is
   *  the last `error` frame it sent — a refusal sends its sentence as a
   *  frame and then closes, and turns up as an immediate close after
   *  `auth` with no `hello` ever having been sent. */
  | { t: 'socket-closed'; why?: string; says?: string; sawHello: boolean
      asked: boolean }
  | { t: 'server'; msg: ServerFrame }
  | { t: 'viewer-asked' }
  | { t: 'viewer-ready' }
  /** The viewer went away. `rfb` says whether the picture had actually
   *  arrived: a socket that closed before RFB (a refusal, a bad token, a
   *  Ghost with no browser) can be retried, because the handshake never
   *  started. One that closed after it cannot. */
  | { t: 'viewer-lost'; detail: string; rfb: boolean; refused?: string }
  | { t: 'finish' }
  | { t: 'cancel' }
  | { t: 'cancel-done' }
  | { t: 'open-viewer' }
  | { t: 'label-required' }
  | { t: 'reset' }
  /** The operator read and dismissed an error. The recording itself is
   *  untouched: a rejected action ("the browser is not connected") is a
   *  notice, not the end of the recording, and dismissing it must not
   *  throw away the trace. */
  | { t: 'dismiss-error' }
)

export type ServerFrame =
  | { t: 'hello' }
  /** The Ghost attached its stream; the viewer can now open automatically. */
  | { t: 'attached' }
  | { t: 'desktop_ready' }
  | { t: 'trace' | 'trace_end'; events: number; dropped: number }
  | { t: 'finish_ack' }
  | { t: 'draft'; steps: RecordedStep[]; origins: string[]; need: string[]; have: string[] }
  | { t: 'needs'; detail?: string }
  | { t: 'slow'; detail?: string }
  | { t: 'dropped'; detail?: string }
  | { t: 'error'; detail?: string; status?: number }
  | ({ t: 'saved' } & SavedRecording)
  /** The end of the assignment, sent when `finish` was asked for: the
   *  browser is closing and the socket stays open for the `save`. */
  | { t: 'stop'; reason?: string }
  | { t: 'bye'; reason?: string }

/** Treat an unread frame as one this build does not understand rather than
 *  as nothing: a newer server saying something new is ordinary. */
export function asServerFrame(m: unknown): ServerFrame | null {
  if (!m || typeof m !== 'object') return null
  const t = (m as { t?: unknown }).t
  return typeof t === 'string' && KNOWN.has(t) ? (m as ServerFrame) : null
}

const KNOWN = new Set([
  'hello', 'attached', 'desktop_ready', 'trace', 'draft', 'needs', 'slow',
  'dropped', 'error', 'saved', 'bye', 'stop', 'trace_end', 'finish_ack',
])

/** Which API field names each phase, for the chip. Kept short: the phase
 *  is a fact, and the sentence beside it says what it means. */
export const PHASE_LABEL: Record<Phase, string> = {
  form: 'not started',
  starting: 'starting…',
  waiting: 'waiting for a browser',
  desktop: 'live',
  saving: 'finishing…',
  saved: 'saved',
  cancelled: 'cancelled',
  lost: 'connection lost',
  failed: 'failed',
}

/** The one sentence that says where the recording stands. Shown beside the
 *  chip, because "live" alone does not say what "live" is attached to. */
export function phaseNote(r: Rec, purpose: Purpose): string {
  switch (r.phase) {
    case 'form':
      return purpose === 'signin'
        ? 'Sign in to the account in the browser. What you do becomes the '
          + 'replay that renews it.'
        : 'Create the account in the browser. What you do becomes the '
          + 'recording; the account runs once.'
    case 'starting':
      return 'Opening a browser on a Ghost…'
    case 'waiting':
      return 'The recording is open and waiting for a Ghost to open the '
        + 'browser. Nothing has been recorded yet.'
    case 'desktop':
      if (r.rfbSeen && !r.viewerAsked) return 'The control connection is still open.'
      return r.needsHuman
        ? 'The application wants a person: use the browser exactly as you '
          + 'would in a tab. Nothing is replayed for you.'
        : 'Click, type and scroll directly in Chromium. The recorder captures a trace as you go.'
    case 'saving':
      return 'Finalizing and sealing the recorded trace…'
    case 'saved':
      return 'The recording is stored. Choose Done to return to the accounts list.'
    case 'cancelled':
      return 'Cancelled. The browser is closed and nothing was stored.'
    case 'lost':
      return 'The connection to the recording dropped. The browser on the '
        + 'Ghost is closed when the job ends, but this dialog can no longer '
        + 'see or drive it.'
    case 'failed':
      return 'The recording could not start. Nothing was stored.'
  }
}

/** A recording that exists and could still be driven. `starting` is in
 *  here because the socket is open from the moment the POST returns: a
 *  refusal arrives as a close while the phase is still `starting`, and a
 *  close that nothing listens for is a dialog stuck on "starting".
 *  `lost` and `failed` are not live — there is nothing left to drive — but
 *  `lost` may still be finished by hand, see `canFinish`. */
const LIVE = new Set<Phase>(['starting', 'waiting', 'desktop', 'saving'])

export function isLive(r: Rec): boolean { return LIVE.has(r.phase) }

/** A native recording needs an authenticated control socket and a nonempty trace. */
export function canFinish(r: Rec, label: string): boolean {
  return (r.phase === 'desktop' || r.phase === 'waiting')
    && r.sawHello && r.traceEvents > 0 && label.trim().length > 0
}

/** Why Finish is disabled, in words. `null` when it is not. */
export function finishHint(r: Rec, label: string): string | null {
  if (r.phase === 'saved' || r.phase === 'cancelled' || r.phase === 'failed'
      || r.phase === 'lost' || r.phase === 'saving') return null
  if (!label.trim()) return 'Give the account a name first.'
  if (r.traceEvents === 0) {
    return 'Nothing has been recorded yet — do the sign-up or sign-in in the '
      + 'browser first.'
  }
  if (!r.sawHello) {
    return 'Waiting for a Ghost to open the browser.'
  }
  return null
}

/** Cancel: available while anything is open, and the only exit that
 *  promises the browser is closed and nothing is stored.
 *
 *  `starting` is in the list on purpose. The POST has been sent and the
 *  server makes the job before it answers, so there is a window where a
 *  browser is being opened and the operator has changed their mind. Cancel
 *  during it is real: the dialog sends `stop` if a socket exists and, when
 *  the reply lands, stops the job it created (`stopJobQuietly`). Leaving
 *  the button disabled there was the one state where Cancel did nothing
 *  and said nothing.
 */
export function canCancel(r: Rec): boolean {
  return r.phase === 'starting' || r.phase === 'waiting' || r.phase === 'desktop'
}

/** Apply one event. Pure: same state and event, same next state.
 *
 *  `of` is checked first: an event that names a job this recording is no
 *  longer on is a message about something that has ended, and applying it
 *  would be applying it to the wrong recording.
 */
export function reduce(r: Rec, e: Event): Rec {
  // A message about a job this recording is no longer on belongs to a
  // recording that has ended, and applying it would be applying it to the
  // wrong one -- a `bye` from a cancelled attempt arriving after "record
  // again" would cancel the new one before it opened.
  //
  // `of` is null only for the operator's own actions. Before `started`
  // there is no job to compare against, but the only server frame that
  // legitimately arrives then is the refusal itself, so that is the one
  // event allowed through by a non-null `of` with no job.
  if (e.of != null && r.job === null && !(r.phase === 'starting' && e.t === 'socket-closed')) {
    return r
  }
  if (e.of != null && r.job !== null && r.job.job !== e.of) return r
  switch (e.t) {
    case 'start':
      return { ...INITIAL, phase: 'starting' }
    case 'started':
      // The job is the only thing carried in; everything else starts from
      // the empty recording so a retry cannot inherit a previous attempt.
      return { ...INITIAL, phase: 'starting', job: e.job }
    case 'start-failed':
      return { ...INITIAL, phase: 'failed', error: e.detail }
    case 'socket-open':
      // `starting` is the POST that opened it; `waiting` is a socket this
      // recording already had (a retry, or a re-open after the operator
      // dismissed a notice). Anything else is not this socket's recording.
      return r.phase === 'starting' || r.phase === 'waiting'
        ? { ...r, phase: 'waiting' }
        : r
    case 'socket-failed':
      if (!isLive(r)) return r
      return {
        ...r, phase: r.phase === 'saving' ? 'lost' : 'failed',
        error: e.detail, viewerReady: false,
      }
    case 'socket-closed': {
      if (r.phase === 'saved' || r.phase === 'cancelled') return r
      if (!isLive(r)) return r
      const why = (e.why ?? '').trim() || (e.says ?? '').trim()
      if (why && !e.asked) {
        // A sentence means the server decided something, and its words are
        // the answer. Nothing was stored: a refusal happens before a
        // recording exists.
        return { ...r, phase: 'failed', error: why, viewerReady: false }
      }
      // Closed without a sentence. If the recording was finished, this is
      // the gap between `saved` and the socket closing; if not, it is a
      // connection we lost and must not call "cancelled".
      return {
        ...r, phase: 'lost', viewerReady: false,
        error: !e.sawHello
          ? 'The recording closed before the server opened it. Nothing was '
            + 'stored; check the accounts below, and the Ghost this recording '
            + 'needs.'
          : e.asked
            ? 'The recording closed before the server said it was saved. '
              + 'Whether it was stored is not known from here — check the '
              + 'accounts below.'
            : 'The connection to the recording closed unexpectedly. The '
              + 'browser is closed when the job ends; nothing was stored.',
      }
    }
    case 'viewer-asked':
      return { ...r, viewerAsked: true, viewerReady: false }
    case 'viewer-ready':
      return { ...r, phase: 'desktop', viewerReady: true, viewerAsked: true, rfbSeen: true }
    case 'viewer-lost':
      if (r.phase !== 'desktop' && r.phase !== 'waiting') return r
      // The picture is gone; the recording is not. `viewerAsked` goes back
      // to false so the pane stops rendering the component that just
      // unmounted.
      //
      // What happens NEXT depends on whether RFB ever started, and the two
      // answers are not interchangeable:
      //
      //   no RFB yet  -- the handshake never began (the socket was refused,
      //                  the token was wrong, no browser had attached). A
      //                  new viewer is a fresh handshake, and the server
      //                  allows it. Offer it.
      //   RFB seen    -- the framebuffer cannot be resumed by a second
      //                  viewer. Offering "reopen" would be a button that
      //                  is refused every time. Say what is true: finish
      //                  this recording if it has what it needs, or cancel
      //                  and start a new one.
      return {
        ...r, viewerReady: false, viewerAsked: false,
        rfbSeen: r.rfbSeen || e.rfb,
        phase: 'desktop',
        // The sentence comes from the FACT, not from the detail the
        // viewer passed: the viewer's detail describes what happened, and
        // `rfbSeen` is what decides whether saying "try again" would be
        // true. Letting the two compete put "reopen and carry on" on a
        // desktop that can never be reopened.
        error: e.refused || (r.rfbSeen || e.rfb ? DESKTOP_LOST_AFTER_RFB : e.detail),
      }
    case 'finish':
      return { ...r, phase: 'saving', viewerReady: false, viewerAsked: false, rfbSeen: true, error: null }
    case 'cancel':
      return { ...r, phase: 'cancelled', viewerReady: false, needsHuman: false }
    case 'cancel-done':
      return { ...r, phase: 'cancelled', viewerReady: false, needsHuman: false }
    case 'open-viewer':
      return r.rfbSeen || !r.sawHello ? r : { ...r, viewerAsked: true, viewerAttempted: true, error: null }
    case 'label-required':
      return { ...r, error: 'Give the account a name before finishing.' }
    case 'reset':
      return { ...INITIAL }
    case 'dismiss-error':
      // A dismissal also clears the note behind it: "still waiting for a
      // ghost" next to a live browser is stale, and it is the notice the
      // operator just said they had read.
      return { ...r, error: null, note: null }
    case 'server':
      return onServer(r, e.msg)
  }
}

function onServer(r: Rec, m: ServerFrame): Rec {
  switch (m.t) {
    case 'hello':
      // `hello` is the server saying it accepted this operator's token and
      // opened the job. Before it, nothing has been recorded.
      //
      // Reached from `form` too, and that is the point: if anything ever
      // resets the dialog's state while a socket is still open (the
      // account prop changing was one way, before it was keyed properly),
      // the server's next frame is what puts the dialog back in step with
      // the recording that is really running -- rather than leaving it
      // on a form nobody can submit.
      if (r.phase === 'saved' || r.phase === 'cancelled') return r
      return { ...r, phase: 'waiting', sawHello: true }
    case 'attached':
    case 'desktop_ready':
      if (r.phase !== 'waiting' && r.phase !== 'desktop') return r
      // Do not re-open on a late desktop notification following viewer loss.
      return { ...r, phase: 'desktop', note: null,
        viewerAsked: r.viewerAsked || (!r.viewerAttempted && !!r.job?.desktop_ws_path),
        viewerAttempted: r.viewerAttempted || !!r.job?.desktop_ws_path }
    case 'trace':
    case 'trace_end':
      if (!Number.isSafeInteger(m.events) || m.events < 0 ||
          !Number.isSafeInteger(m.dropped) || m.dropped < 0) return r
      return { ...r, traceEvents: Math.max(r.traceEvents, m.events),
        traceDropped: Math.max(r.traceDropped, m.dropped) }
    case 'finish_ack':
      return r
    case 'draft':
      return {
        ...r,
        draft: {
          steps: Array.isArray(m.steps) ? m.steps : [],
          origins: Array.isArray(m.origins) ? m.origins : [],
          need: Array.isArray(m.need) ? m.need : [],
          have: Array.isArray(m.have) ? m.have : [],
        },
      }
    case 'needs':
      return { ...r, needsHuman: true, note: m.detail ?? r.note }
    case 'slow':
      return { ...r, note: m.detail ?? r.note }
    case 'dropped': {
      const d = String(m.detail ?? 'an interaction')
      // Bounded: a page that fights the recorder can produce hundreds,
      // and the list is a hint, not the record.
      const dropped = [...r.dropped, d].slice(-6)
      return { ...r, dropped }
    }
    case 'error':
      // An error while saving is the save refusing; errors during a live
      // recording are usually "the browser is not connected" for one
      // action, and must not end the recording.
      return r.phase === 'saving'
        ? { ...r, phase: 'desktop', error: `Recording not saved: ${m.detail ?? 'the save was refused'}` }
        : { ...r, error: String(m.detail ?? 'the recording reported an error') }
    case 'saved':
      return {
        ...r, phase: 'saved', viewerReady: false, needsHuman: false,
        error: null, note: null,
        saved: {
          recording_id: m.recording_id, account_id: m.account_id,
          label: m.label, kind: m.kind, recording_kind: m.recording_kind,
          has_trace: m.has_trace === true, trace_events: m.trace_events, trace_dropped: m.trace_dropped,
        },
      }
    case 'stop':
      // The assignment ended. The recording is still waiting for `saved`
      // or a refusal, so the operator is told what is happening rather
      // than left on "finishing…" with no explanation.
      return { ...r, phase: 'saving', viewerReady: false,
        note: m.reason === 'finished'
          ? 'The browser is closing. The recording is being stored.'
          : (m.reason ?? r.note) }
    case 'bye':
      if (r.phase === 'saved' || r.phase === 'cancelled') return r
      return {
        ...r, phase: 'cancelled', viewerReady: false,
        note: m.reason === 'stopped' ? 'Cancelled. Nothing was stored.' : m.reason ?? r.note,
      }
  }
}

/** The picture was lost after it had actually arrived.
 *
 *  Said in the operator's terms, and it is the truth rather than a
 *  limitation we chose: x11vnc is opened once per job behind `-inetd`, and
 *  the server sends `rfb_open` down the tunnel once. A second viewer
 *  cannot resume the first one's framebuffer, so it is refused. An honest
 *  "this cannot be reattached" is worth more than a Reopen button that
 *  fails. */
export const DESKTOP_LOST_AFTER_RFB =
  'The desktop connection is gone and it cannot be reattached. A remote '
  + 'session cannot be resumed by a second viewer, so this recording\'s '
  + 'screen is gone for good. If you have recorded enough, finish and save '
  + 'it now. Otherwise cancel and start a new recording.'

/** What the panel may offer once the viewer is down.
 *
 *  `retry` only when the RFB handshake never started -- that is the one
 *  failure a new socket actually fixes. `finish` when there is something
 *  worth storing. `cancel` is always the honest way to stop. */
export function viewerOffer(r: Rec): {
  retry: boolean
  finish: boolean
  hint: string
} {
  const over = r.phase === 'saved' || r.phase === 'cancelled'
    || r.phase === 'saving' || r.phase === 'lost' || r.phase === 'failed'
  const hasWork = r.traceEvents > 0
  if (over) return { retry: false, finish: false, hint: '' }
  if (r.rfbSeen) {
    return {
      retry: false,
      finish: hasWork,
      hint: hasWork
        ? 'The screen is gone and cannot be reattached. Finish and save what '
          + 'was recorded, or cancel and start a new recording.'
        : 'The screen is gone before anything was recorded. Cancel and start '
          + 'a new recording.',
    }
  }
  return {
    retry: true,
    finish: hasWork,
    hint: r.viewerAttempted ? 'The desktop did not open. Try again, or cancel.'
      : 'Open the desktop to drive Chromium directly.',
  }
}

/** The account a `saved` frame names, if it names one. That is
 *  `account_id`: `recording_id` is the job and is always present, so
 *  reading it as the account would point the list at a row that may not
 *  exist. Null when the frame names no account, because an invented id is
 *  a wrong answer. */
export function savedRecordingId(s: SavedRecording | null): number | null {
  if (!s) return null
  const id = s.account_id
  return typeof id === 'number' && Number.isFinite(id) ? id : null
}

export function recordingCaptureSummary(r: { has_trace?: boolean; trace_events?: number | null; trace_dropped?: number | null }): string {
  if (!r.has_trace) return 'No native trace stored.'
  if (r.trace_events == null) return 'Trace stored. Persisted counts are unavailable.'
  const omissions = r.trace_dropped == null ? 'omission count unavailable' : `${r.trace_dropped} omitted`
  return `${r.trace_events} ${r.trace_events === 1 ? 'event' : 'events'} stored · ${omissions}`
}

/** The recording's own id, for the sentence that says what was stored. */
export function savedTraceNote(s: SavedRecording | null): string | null {
  if (!s || typeof s.recording_id !== 'number') return null
  const rec = `recording ${s.recording_id}`
  return s.has_trace
    ? `${rec} kept the traffic trace its browser observed, for an authorised agent to work from.`
    : `${rec} was stored without a trace: this server or Ghost did not report one.`
}

// --------------------------------------------------------- the TLS switch

/** The sentence under the TLS checkbox. It is off by default and says
 *  exactly what turning it on accepts — a certificate this browser would
 *  refuse is the whole content of "could be the wrong server". */
export const TLS_WARNING =
  'The browser will accept any certificate from this origin, including one '
  + 'for the wrong host or signed by nobody. That is what lets you record '
  + 'against a staging box with a self-signed certificate — and it is also '
  + 'what would hide that you were talking to something else. Do not use it '
  + 'for an application a real user signs in to.'

/** Shown while the switch is on, wherever it is on. Short, because it sits
 *  on a row. */
export const TLS_ON_CHIP = 'TLS checks off'

/** The per-account toggle's two states, in words.
 *
 *  This is an account's own property on its own origin — never a session
 *  or site-wide setting. "Default" means Chromium's judgement: a
 *  certificate it refuses stops the replay, which is the safe answer. */
export function tlsState(allow: boolean): { label: string; hint: string } {
  return allow
    ? {
      label: 'accepting any certificate',
      hint: 'Replay and the recorder accept whatever certificate this origin '
        + 'presents. Turn it off to go back to normal verification.',
    }
    : {
      label: 'normal verification',
      hint: 'Replay stops if this origin’s certificate is one Chromium would '
        + 'refuse. Only turn this off for an application whose certificate '
        + 'you know is self-signed or otherwise unusual.',
    }
}

/** What the per-account TLS change is allowed to do right now.
 *
 *  A live recording, a queued or running replay and a retired account are
 *  the three refusals the server will make (409 / 409 / retired). Saying
 *  them here means the button is disabled with a reason rather than
 *  failing after the click. */
export function tlsEditable(a: {
  retired_at: string | null
  busy: boolean
}, canWritePassword: boolean): { ok: boolean; why: string | null } {
  if (!canWritePassword) {
    return { ok: false, why: 'Changing this needs write access to the engagement.' }
  }
  if (a.retired_at) {
    return { ok: false, why: 'This account is retired; its settings are frozen.' }
  }
  if (a.busy) {
    return {
      ok: false, why: 'A recording or a replay is using this account right now. '
        + 'Wait for it to finish — changing this mid-run would change what the '
        + 'running browser did.',
    }
  }
  return { ok: true, why: null }
}

// ----------------------------------------------------- the warning label

/** The one thing worth saying about the viewer on a private deployment.
 *
 *  noVNC wants a secure context for its full API. Signing in, the sockets
 *  and the RFB handshake all work over plain HTTP on a private network,
 *  and the library says so in its own console. We do not disable anything
 *  to make that work — the tunnels are authenticated by the app on the
 *  first frame — and this line is what the operator gets instead of a
 *  silent warning in a console they will never open.
 */
export function viewerWarning(isSecure: boolean): string | null {
  return isSecure ? null
    : 'This page is served over plain HTTP. The browser view works, but '
      + 'your browser reports the page as not secure: treat anything it '
      + 'shows and anything you type as readable on this network.'
}

/** The states of the desktop panel that need to be told apart, because
 *  each has a different thing the operator can do about it. */
export type ViewerState =
  | 'off'         // no viewer asked for; the page has not been opened
  | 'connecting'  // waiting for the server's `ready`
  | 'live'        // RFB constructed, frames should be arriving
  | 'closed'      // the socket closed before or after the picture

export function viewerState(r: Rec, asked: boolean): ViewerState {
  if (!asked) return 'off'
  if (r.viewerReady) return 'live'
  return isLive(r) ? 'connecting' : 'closed'
}

/** A viewer that exists but was never given a socket is a bug, not a
 *  state; a viewer asked for on a backend that sends no `desktop_ws_path`
 *  is a mismatch worth naming exactly. */
export const NO_DESKTOP =
  'This server did not return a desktop socket for the recording, so there '
  + 'is no browser view to open. The recording itself is still running on '
  + 'the Ghost — cancel it here. (The API contract expects '
  + '`desktop_ws_path` from POST /api/credentials/accounts/record.)'
