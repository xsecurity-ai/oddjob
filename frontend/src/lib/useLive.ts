import { useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { sessionSpoke } from './c2unseen'

export type LiveState = 'connecting' | 'live' | 'offline'

/**
 * Subscribes to the server's SSE change stream and invalidates the React Query
 * cache when anything changes, which is what makes the grids refresh by
 * themselves.
 *
 * Why invalidate rather than push rows down the wire: the event carries no
 * data, only "this kind changed". The client then refetches the authoritative
 * state. That keeps one source of truth and means a missed event is
 * self-healing rather than leaving the grid permanently wrong.
 *
 * Bursty writes — a bulk import publishes one event, but a script firing 50
 * single POSTs publishes 50 — are coalesced on a short timer so the grid
 * refetches once instead of 50 times.
 */
const COALESCE_MS = 250

/**
 * ...but the coalescing timer is reset by every event, so a stream of them
 * arriving closer together than COALESCE_MS never reaches the end of it. A
 * long import publishing steadily would hold the refresh off for the whole
 * import — the grid stops updating exactly while the most is happening, and
 * `refetchOnWindowFocus` is off, so nothing else comes along to fix it.
 *
 * This is the ceiling on that wait: however busy the stream, the grid
 * refreshes at least this often.
 */
const MAX_WAIT_MS = 2_000

/**
 * How long the next refresh should wait, given when the current burst
 * started. 0 means "the ceiling is reached, refresh now".
 *
 * Pulled out of the hook so the starvation case can be tested without a
 * browser: the bug it exists for is invisible in any single call, and only
 * shows up as a sequence of events that each look perfectly reasonable.
 */
export function coalesceDelay(now: number, burstAt: number): number {
  if (!burstAt) return COALESCE_MS
  const waited = now - burstAt
  if (waited >= MAX_WAIT_MS) return 0
  // Never schedule past the ceiling, or the cap is only advisory.
  return Math.min(COALESCE_MS, MAX_WAIT_MS - waited)
}

/**
 * Which cached queries an event can have changed, by the first element
 * of their query key. An entry matches a key equal to it or starting
 * with it, so 'ghost' covers ghost-tasks, ghost-queue and the rest.
 *
 * This used to be "refresh everything" on every event. With Ghosts
 * posting a result every few seconds -- each one five events -- every
 * open query refetched about every two seconds: the big grids, the
 * stats, and also the signed-in user, the project list, Slack status
 * and the color legend, none of which a scan result can change. One
 * hour on a live engagement was ~900 refetches of the targets grid and
 * ~430 each of five things that never moved, and the page felt it.
 *
 * Generous on purpose, because the kinds do not partition the grids (a
 * new service changes a target's open-port count): every data kind also
 * refreshes the target and stats queries. A kind not listed here
 * refreshes everything except STATIC, so a new event degrades to the
 * old behaviour rather than to a stale page.
 */
const DATA = ['target', 'stats', 'explore', 'timeline']
const KIND_KEYS: Record<string, string[]> = {
  agents: ['agents', 'ghost', 'enumerate-pending', 'targets-unscanned', 'web-pending',
           'probe-pending', 'standing-order'],
  targets: [...DATA, 'collateral', 'exploration-coverage', 'intel', 'enumerate', 'takeovers', 'scope-', 'dns-records', 'merge-plan',
            'web-pending', 'probe-pending', 'asset-search', 'tags', 'tagged'],
  services: [...DATA, 'exploration-coverage', 'services'],
  vulns: [...DATA, 'exploration-coverage', 'vuln', 'remediation'],
  web: [...DATA, 'exploration-coverage', 'web', 'packet', 'replay', 'takeovers', 'secret', 'asset'],
  repositories: ['repositor', 'source-check', 'vuln'],
  pocs: [...DATA, 'poc', 'vuln'],
  c2: [...DATA, 'c2', 'proxy-grants'],
  credentials: [...DATA, 'credentials', 'secret', 'test-accounts', 'test-account-recordings'],
  tags: [...DATA, 'tags', 'tagged'],
  projects: [...DATA, 'exploration-coverage', 'intel', 'project', 'scope', 'standing-order', 'enumerate-ranges', 'domain-roots', 'slack-me', 'project-slack'],
  intel: ['intel', 'target-detail', 'exploration-coverage'],
  reports: ['report', 'pack-history', 'pack-usage'],
  approvals: ['approvals', 'approval-rules', 'agentic-sessions', 'agent-missions'],
  // A log book write also lands on the target's timeline (DATA).
  logbook: [...DATA, 'exploration-coverage', 'logbook'],
  actions: ['actions', 'audit'],
  trash: ['trash'],
  jobs: ['jobs', 'agent-missions', 'agentic-sessions'],
  users: ['users', 'groups', 'acl', 'me', 'api-keys'],
  acl: ['acl', 'users', 'groups', 'project', 'me', 'intel', 'exploration-coverage'],
  settings: ['settings', 'site-health', 'slack-bot-status', 'project-slack',
             'auth-methods', 'project-config'],
}

/** Answered once per sign-in and changed by the user's own actions,
 *  whose mutations refresh them directly. An unlisted event kind does
 *  not touch these; a listed kind that names one still does. */
const STATIC = new Set([
  'me', 'setup-required', 'auth-methods', 'import-formats', 'report-kinds',
  'settings-defaults', 'ghost-downloads', 'cloud-providers', 'project-slack',
  'agent-session', 'agent-sessions', 'agent-status',
])

/** Should a query with this key be refreshed after events of these
 *  kinds? Pure, for the tests. */
export function touches(key: readonly unknown[], kinds: Iterable<string>): boolean {
  const head = String(key[0] ?? '')
  for (const k of kinds) {
    const prefixes = KIND_KEYS[k]
    if (!prefixes) {
      if (!STATIC.has(head)) return true
      continue
    }
    if (prefixes.some((p) => head === p || head.startsWith(p))) return true
  }
  return false
}

/** Least time between two refreshes while a stream keeps arriving. */
export const MIN_GAP_MS = 4_000

export function useLive(enabled: boolean): LiveState {
  const qc = useQueryClient()
  const [state, setState] = useState<LiveState>('connecting')
  const timer = useRef<number | undefined>(undefined)
  //: When the current burst began, so the wait can be capped. 0 = no burst.
  const burstAt = useRef(0)
  //: A refresh that was due while the tab was hidden. Refetching into a
  //: document nobody is looking at buys nothing and costs a round trip per
  //: query per event; this remembers that one is owed instead.
  const owed = useRef(false)
  //: The kinds seen since the last refresh, and when that refresh ran.
  const kinds = useRef(new Set<string>())
  const lastFire = useRef(0)

  useEffect(() => {
    // Only connect once authenticated. /api/events is behind auth, and an
    // EventSource that receives an HTTP error does NOT retry (unlike a
    // dropped connection) -- so one attempt made while signed out would stay
    // dead for the rest of the session. `enabled` in the dep array is what
    // rebuilds it after login.
    if (!enabled) {
      setState('offline')
      return
    }
    const es = new EventSource('/api/events')

    const fire = () => {
      window.clearTimeout(timer.current)
      timer.current = undefined
      burstAt.current = 0
      if (document.visibilityState === 'hidden') {
        owed.current = true
        return
      }
      // Spaced out while a stream keeps coming: a Ghost fleet posts a
      // result every few seconds, and refetching the grids for each one
      // is all the browser would do.
      const wait = lastFire.current + MIN_GAP_MS - Date.now()
      if (wait > 0) {
        timer.current = window.setTimeout(fire, wait)
        return
      }
      owed.current = false
      const pending = [...kinds.current]
      kinds.current.clear()
      lastFire.current = Date.now()
      // Only what these kinds can have changed: see KIND_KEYS.
      void qc.invalidateQueries({ predicate: (q) => touches(q.queryKey, pending) })
    }

    const refresh = () => {
      const now = Date.now()
      const delay = coalesceDelay(now, burstAt.current)
      if (!burstAt.current) burstAt.current = now
      if (delay === 0) {
        fire()                      // the burst has had its grace; refresh now
        return
      }
      window.clearTimeout(timer.current)
      timer.current = window.setTimeout(fire, delay)
    }

    // Coming back to the tab settles whatever was skipped while it was
    // hidden. Without this the skip above would be a correctness bug
    // rather than an optimisation: `refetchOnWindowFocus` is off, so
    // nothing else would ever refetch.
    const onVisible = () => {
      if (document.visibilityState === 'visible' && owed.current) {
        fire()
      }
    }
    document.addEventListener('visibilitychange', onVisible)

    // A shell speaking is the one change that has to be noticed
    // rather than merely refetched: the row it belongs to may be on a
    // page the operator is not looking at. Everything else about the
    // event is still handled by refetching -- this only remembers
    // that the session is unread.
    const note = (e: MessageEvent<string>) => {
      try {
        const m = JSON.parse(e.data) as {
          kind?: string; action?: string; project?: string; session?: number
          shell_kind?: string
        }
        if (m.kind !== 'c2' || !m.project || typeof m.session !== 'number') return
        // Only a caught callback blinks the C2 badge. An operator
        // terminal (host/jail) speaking is our own shell and lives on
        // another page; it must not light up C2. `shell_kind` is only
        // on the arrived/output events, so a missing value here means
        // one of those is not what this is.
        if ((m.action === 'arrived' || m.action === 'output')
            && m.shell_kind === 'reverse') {
          sessionSpoke(m.project, m.session)
        }
      } catch {
        // A payload we cannot read is not worth breaking the stream
        // for; the refetch below still happens.
      }
    }

    es.addEventListener('hello', () => setState('live'))
    es.addEventListener('change', (e) => {
      note(e)
      let kind = '*'
      try {
        kind = String((JSON.parse(e.data) as { kind?: string }).kind || '*')
      } catch { /* unreadable: '*' refreshes everything but STATIC */ }
      kinds.current.add(kind)
      refresh()
    })
    es.onopen = () => setState('live')
    es.onerror = () => {
      // EventSource reconnects on its own; just reflect the gap in the UI.
      setState((s) => (s === 'live' ? 'connecting' : 'offline'))
    }

    return () => {
      document.removeEventListener('visibilitychange', onVisible)
      window.clearTimeout(timer.current)
      es.close()
    }
  }, [qc, enabled])

  return state
}
