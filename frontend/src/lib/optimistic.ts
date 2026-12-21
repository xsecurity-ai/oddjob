/** Optimistic controls: the switch moves on the click, the request
 *  follows, and the server gets the last word.
 *
 *  Before this every toggle that saved on change waited for the round
 *  trip before it moved. On a busy server that is seconds of a switch
 *  that looks like it ignored the click, and the natural response is
 *  to click again — which sends the opposite value. The cure is not a
 *  spinner, it is moving the control at once and being honest when the
 *  server refuses.
 *
 *  The earlier objection, written into StandingOrders and the Parallel
 *  cell, was real: a toggle that flips and then quietly flips back on a
 *  refetch is how somebody walks away believing scanning is on. So the
 *  rules here are what make an optimistic flip safe to trust:
 *
 *   - **A failure is never silent.** Non-2xx, a network error or a
 *     timeout puts the control back AND raises an alert naming the
 *     action and the reason. A flip-back with nothing said is the bug
 *     the old comment described; a flip-back with "could not turn the
 *     kitchen sink on — 403 admin required" is information.
 *   - **The server reconciles.** On success the control shows the
 *     server's own answer (`reconcile`), the caller writes that answer
 *     into the query cache, and only then is the override dropped — so
 *     a value the server clamped (a parallel ceiling, a mode it refused
 *     to change) is what shows, not what was picked, and there is no
 *     frame of the pre-click value in between.
 *   - **Last click wins.** Every run gets a per-control sequence
 *     number. A response — success or failure — that belongs to a click
 *     which has since been superseded is ignored, so an early request
 *     answering late can never overwrite a newer choice on screen. The
 *     newest request's own settle refetches, which is what makes the
 *     screen converge on the server even if the server applied two
 *     requests in an unexpected order.
 *   - **Pending never blocks.** `pending(key)` is there for a subtle
 *     indicator; nothing here disables the control while it waits.
 *
 *  The override lives here rather than in the react-query cache on
 *  purpose. The views that need this poll (ghosts every 10s, routing
 *  every 15s), and a refetch landing mid-flight would overwrite a value
 *  written into the cache — the flicker this exists to remove. An
 *  override layered OVER the cache is immune to that: the cache can
 *  refresh underneath as often as it likes.
 *
 *  Pure TypeScript with no React, so `test/logic.test.ts` can drive the
 *  orderings that matter (out-of-order answers, failure after success)
 *  deterministically. `useOptimistic` is the React face of it.
 */
import { ApiError } from './api'

export type NoticeSeverity = 'error' | 'warning' | 'info' | 'success'
export type Notify = (n: { severity: NoticeSeverity; message: string }) => void

/** How long a toggle's request may take before it is called failed and
 *  the control put back. Long enough that a slow-but-working server is
 *  not reported as broken; short enough that a hung request does not
 *  leave a control showing a value nobody has confirmed. The request
 *  may still land after this — the settle refetch is what then shows
 *  what actually happened. */
export const DEFAULT_TIMEOUT_MS = 20_000

export interface RunOptions<V, R> {
  /** One control's identity. Two controls must never share one, and
   *  the same control must always produce the same one — include the
   *  project and the row id. */
  key: string
  /** The value to show from now until the server answers. */
  next: V
  /** What is being done, phrased to follow "Could not": "turn the
   *  kitchen sink on", "set routing to mesh". The alert uses it, so it
   *  has to name the control, not just the value. */
  label: string
  /** The request. Called once, after the flip has been shown. */
  send: () => Promise<R>
  /** The value the server says the control now has, out of its answer.
   *  Shown from the moment the answer arrives until the override is
   *  dropped. Omitted: the answer is taken to confirm `next`. */
  reconcile?: (result: R) => V
  /** Write the server's answer into whatever the control reads when no
   *  override is present (normally `qc.setQueryData`). Called only for
   *  the newest click. If it returns a promise (a refetch, for an
   *  endpoint whose answer cannot be written into the cache directly)
   *  the override is held, at the reconciled value, until it settles. */
  onSuccess?: (result: R) => unknown
  /** After the newest click settles either way: normally a refetch,
   *  which is what converges the screen on the server's truth. */
  onSettled?: () => void
  notify?: Notify
  timeoutMs?: number
}

export type RunOutcome = 'ok' | 'failed' | 'superseded'

/** One request that flips several controls at once: a group's
 *  "mark all of these true positive". Each key is still its own
 *  control with its own sequence number, so a row clicked after the
 *  group owns that row, and the group's late answer cannot overwrite it.
 *
 *  What a group adds over `run` is the PARTIAL answer. A bulk endpoint
 *  that checks permission per item (the triage routes do) can say yes
 *  to nine findings and no to one; putting all ten back would undo nine
 *  saves, and keeping all ten would show a verdict the server never
 *  stored. Only the refused keys go back, and one alert says how many
 *  and why -- ten alerts for one click would bury the reason. */
export interface GroupRunOptions<V, R> {
  /** Every control the request speaks for. Duplicates are ignored. */
  keys: string[]
  /** The value every one of them shows until the server answers. */
  next: V
  /** As `run`, phrased to follow "Could not": "mark 12 findings true
   *  positive". */
  label: string
  send: () => Promise<R>
  /** Out of a SUCCESSFUL answer: which keys the server declined, and
   *  why, in words that fit after "—". Those keys roll back; the rest
   *  stay. Omitted, or no keys: everything was accepted. */
  refused?: (result: R) => { keys: string[]; reason: string } | null
  /** As `run`: write the answer into the cache (or return a refetch to
   *  hold the overrides until it lands). Called only while at least one
   *  key still belongs to this request. */
  onSuccess?: (result: R) => unknown
  onSettled?: () => void
  notify?: Notify
  timeoutMs?: number
}

/** `partial`: some keys were refused and rolled back, the rest saved. */
export type GroupOutcome = RunOutcome | 'partial'

/** `settled`: the server has answered and the entry is only bridging
 *  the gap until the cache the control reads has caught up. */
interface Entry { seq: number; value: unknown; settled: boolean }

/** One macrotask. react-query delivers a cache write to its observers on
 *  a `setTimeout(0)` of its own; dropping the override any sooner would
 *  render one frame of the observer's OLD data, which is the flicker
 *  this module exists to remove. Timers run in order, so waiting one of
 *  our own after the write lands after theirs. */
const nextTask = () => new Promise<void>((r) => setTimeout(r, 0))

/** Why a request failed, in words that fit after "—". The server's own
 *  `detail` is already in an ApiError's message ("project admin
 *  required"), and is the actionable part, so it is kept whole. */
export function failureReason(err: unknown): string {
  if (err instanceof ApiError) return err.message || `HTTP ${err.status}`
  if (err instanceof TimeoutError) return err.message
  // fetch rejects with a TypeError when there is no response at all.
  if (err instanceof TypeError) return `network error (${err.message})`
  if (err instanceof Error) return err.message || err.name
  return String(err)
}

export class TimeoutError extends Error {
  constructor(ms: number) {
    super(`no answer after ${ms >= 1000 ? `${Math.round(ms / 1000)}s` : `${ms}ms`}`)
    this.name = 'TimeoutError'
  }
}

function withTimeout<R>(p: Promise<R>, ms: number): Promise<R> {
  if (!(ms > 0) || !Number.isFinite(ms)) return p
  return new Promise<R>((resolve, reject) => {
    const t = setTimeout(() => reject(new TimeoutError(ms)), ms)
    p.then((v) => { clearTimeout(t); resolve(v) },
           (e) => { clearTimeout(t); reject(e) })
  })
}

export class OptimisticStore {
  private entries = new Map<string, Entry>()
  private seqs = new Map<string, number>()
  private listeners = new Set<() => void>()
  private ver = 0

  /** For `useSyncExternalStore`. */
  subscribe = (fn: () => void) => {
    this.listeners.add(fn)
    return () => { this.listeners.delete(fn) }
  }
  /** A number that changes whenever any override does. */
  version = () => this.ver

  private emit() {
    this.ver++
    for (const fn of this.listeners) fn()
  }

  /** What the control should show: the optimistic value while one is in
   *  flight, otherwise whatever the server last said. */
  value<V>(key: string, server: V): V {
    const e = this.entries.get(key)
    return e ? (e.value as V) : server
  }

  /** Whether this control has a request in flight. For an indicator
   *  only — never a reason to disable the control. */
  pending(key: string): boolean {
    const e = this.entries.get(key)
    return !!e && !e.settled
  }

  /** Whether the control is showing anything other than the cache:
   *  in flight, or answered and waiting for the cache to catch up. */
  overridden(key: string): boolean {
    return this.entries.has(key)
  }

  async run<V, R>(o: RunOptions<V, R>): Promise<RunOutcome> {
    // Sequence numbers outlive the entry: a control whose last request
    // finished and was dropped must still out-rank a request from
    // before it, so the counter is kept separately and never reset.
    const seq = (this.seqs.get(o.key) ?? 0) + 1
    this.seqs.set(o.key, seq)
    this.entries.set(o.key, { seq, value: o.next, settled: false })
    this.emit()

    const mine = () => this.entries.get(o.key)?.seq === seq

    let result: R
    try {
      // `send()` itself may throw synchronously; inside the try either way.
      result = await withTimeout(o.send(), o.timeoutMs ?? DEFAULT_TIMEOUT_MS)
    } catch (err) {
      // A newer click owns the control now. Its own answer decides what
      // shows, and alerting about a value nobody is looking at any more
      // would be noise.
      if (!mine()) return 'superseded'
      this.entries.delete(o.key)
      this.emit()
      o.notify?.({
        severity: 'error',
        message: `Could not ${o.label} — ${failureReason(err)}. `
          + 'It has been put back.',
      })
      o.onSettled?.()
      return 'failed'
    }
    if (!mine()) return 'superseded'
    // The server's answer shows at once, then the cache is brought up
    // to it, and only after the cache has reached its readers is the
    // override dropped.
    const reconciled = o.reconcile ? o.reconcile(result) : o.next
    this.entries.set(o.key, { seq, value: reconciled, settled: true })
    this.emit()
    try {
      await o.onSuccess?.(result)
      await nextTask()
    } catch {
      // A refetch that failed is not the toggle failing: the server
      // accepted the change. Fall through and let the poll catch up.
    }
    // A click made while this one was settling owns the entry now.
    if (mine()) {
      this.entries.delete(o.key)
      this.emit()
    }
    o.onSettled?.()
    return 'ok'
  }

  /** `run` for several controls and one request. See `GroupRunOptions`.
   *
   *  The same rules, per key: the flip shows at once; a failure of the
   *  whole request puts back every key this request still owns, with
   *  one alert; a key a newer click has taken is left to that click;
   *  overrides are dropped only after `onSuccess` has brought the cache
   *  up. The one addition is `refused`, which turns a success into a
   *  partial one. */
  async runGroup<V, R>(o: GroupRunOptions<V, R>): Promise<GroupOutcome> {
    const keys = [...new Set(o.keys)]
    if (!keys.length) return 'ok'
    const mineSeq = new Map<string, number>()
    for (const k of keys) {
      const seq = (this.seqs.get(k) ?? 0) + 1
      this.seqs.set(k, seq)
      mineSeq.set(k, seq)
      this.entries.set(k, { seq, value: o.next, settled: false })
    }
    this.emit()

    const mine = (k: string) => this.entries.get(k)?.seq === mineSeq.get(k)
    const owned = () => keys.filter(mine)
    const putBack = (ks: string[]) => {
      for (const k of ks) this.entries.delete(k)
      this.emit()
    }

    let result: R
    try {
      result = await withTimeout(o.send(), o.timeoutMs ?? DEFAULT_TIMEOUT_MS)
    } catch (err) {
      const back = owned()
      // Every key has been clicked again since; those clicks decide.
      if (!back.length) return 'superseded'
      putBack(back)
      o.notify?.({
        severity: 'error',
        message: `Could not ${o.label} — ${failureReason(err)}. `
          + (back.length === 1 ? 'It has been put back.'
                               : `All ${back.length} have been put back.`),
      })
      o.onSettled?.()
      return 'failed'
    }
    const still = owned()
    if (!still.length) return 'superseded'

    const ref = o.refused?.(result) ?? null
    const refusedSet = new Set(ref?.keys ?? [])
    // Only what this request still shows is put back. A refused key a
    // newer click has since taken is that click's business.
    const back = still.filter((k) => refusedSet.has(k))
    const kept = still.filter((k) => !refusedSet.has(k))
    for (const k of back) this.entries.delete(k)
    for (const k of kept) {
      this.entries.set(k, { seq: mineSeq.get(k)!, value: o.next, settled: true })
    }
    this.emit()
    if (back.length) {
      o.notify?.({
        severity: 'error',
        message: `Could not ${o.label} for ${back.length} of ${keys.length}`
          + ` — ${ref?.reason || 'refused by the server'}. `
          + (back.length === 1 ? 'That one has been put back'
                               : `Those ${back.length} have been put back`)
          + (kept.length ? `; the other ${kept.length} were saved.` : '.'),
      })
    }
    try {
      await o.onSuccess?.(result)
      await nextTask()
    } catch {
      // As in `run`: a refetch failing is not the change failing.
    }
    const left = keys.filter((k) => mine(k))
    if (left.length) putBack(left)
    o.onSettled?.()
    if (!back.length) return 'ok'
    return kept.length ? 'partial' : 'failed'
  }
}

/** The one store the app uses. Keys carry the project, so sharing it
 *  across views is correct: the standing-orders button's running count
 *  and the dialog's switches agree because they read the same entry. */
export const optimisticStore = new OptimisticStore()
