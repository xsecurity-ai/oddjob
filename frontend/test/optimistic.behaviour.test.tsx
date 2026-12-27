/**
 * Optimistic toggles, clicked (#546).
 *
 *     npm run test:logic
 *
 * `logic.test.ts` drives the store's orderings by hand. This one mounts
 * the real controls — the standing orders and a ghost's debug switch —
 * on the fake DOM, clicks them against a server the test answers by
 * hand, and reads back what the operator would see:
 *
 *   - the switch moves on the click, before the server has said anything
 *   - a refused save puts it back AND puts an alert on screen naming the
 *     control and the server's reason
 *   - two quick clicks end on the second, even when the first answers last
 *
 * A checkbox in a browser flips `checked` itself before the click event
 * reaches React; the fake DOM has no default actions, so `toggle()` does
 * that step by hand and then dispatches the click.
 */
import { newContainer } from './fake-dom'
import { strict as assert } from 'node:assert'
import { createRoot } from 'react-dom/client'
import { act } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthProvider } from '../src/lib/auth'
import { NotifyProvider } from '../src/lib/notify'
import { StandingOrdersControls } from '../src/components/StandingOrders'
import { GhostDebugView } from '../src/views/GhostDebugView'
import { TargetTaskButton, useOpenTasks } from '../src/components/TargetTaskButton'
import { startingGoal, type TaskScope } from '../src/components/TargetTaskDialog'
import { LIMITS, limitsBody, limitsOk } from '../src/components/TaskLimits'
import type { Mission, GhostAgent, Project, Vuln } from '../src/lib/api'
import { api } from '../src/lib/api'
import { useQuery } from '@tanstack/react-query'
import { TriageButtons, invalidateTriage, useSetSeverity } from '../src/components/TriageButtons'
import { useOptimistic } from '../src/lib/useOptimistic'
import { severityKey } from '../src/lib/severity'
import type { VulnDetail } from '../src/lib/api'

const flush = () => act(async () => { await new Promise((done) => setTimeout(done, 15)) })

/** A request the test answers when it chooses. */
function held() {
  let answer!: (r: Response) => void
  const promise = new Promise<Response>((r) => { answer = r })
  return { promise, ok: (body: unknown) => answer(Response.json(body)),
           refuse: (status: number, detail: string) =>
             answer(Response.json({ detail }, { status })) }
}

interface Route { method: string; path: string; reply: () => Promise<Response> | Response }
const baseFetch = globalThis.fetch
function serve(routes: Route[]) {
  const seen: string[] = []
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    const u = new URL(String(url), 'http://oddjob.acme.example')
    const method = init?.method ?? 'GET'
    seen.push(`${method} ${u.pathname}`)
    // The FIRST matching route answers and is consumed, so a test can
    // queue two answers to the same PATCH in the order it wants them.
    const i = routes.findIndex((r) => r.method === method && r.path === u.pathname)
    if (i < 0) throw new Error(`no fake route for ${method} ${u.pathname}`)
    const r = routes[i]
    if (r.method !== 'GET') routes.splice(i, 1)
    return r.reply()
  }) as typeof fetch
  return seen
}

function client(role: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  qc.setQueryData(['setup-required', 0], { setup_required: false })
  qc.setQueryData(['me', 0], { user: { username: 'synthetic' }, projects: { ACME: role } })
  return qc
}

const input = (host: ReturnType<typeof newContainer>, attr: string, value: string) => {
  const el = host.querySelector(`[${attr}="${value}"]`)
  assert(el, `no control ${attr}=${value}`)
  return el as unknown as { checked: boolean; disabled: boolean; click(): void }
}
async function toggle(el: { checked: boolean; click(): void }) {
  await act(async () => { el.checked = !el.checked; el.click() })
}
const text = () => document.body.textContent ?? ''

async function mount(qc: QueryClient, ui: React.ReactNode) {
  const host = newContainer()
  const root = createRoot(host)
  await act(async () => root.render(
    <QueryClientProvider client={qc}><NotifyProvider><AuthProvider>
      {ui}
    </AuthProvider></NotifyProvider></QueryClientProvider>))
  await flush()
  return {
    host,
    done: async () => { await act(async () => root.unmount()); host.remove(); qc.clear() },
  }
}

// ----------------------------------------------------- standing orders
{
  let server = {
    id: 1, code: 'ACME', name: 'ACME', kitchen_sink: false, auto_amass: false,
    auto_nmap: 'off', auto_web: 'off', auto_nuclei: 'off', auto_poc: 'off',
    nmap_aggressive: true,
  } as unknown as Project
  const project = () => Response.json(server)
  const patches: ReturnType<typeof held>[] = []
  const patch = () => { const h = held(); patches.push(h); return h.promise }
  const routes: Route[] = [
    { method: 'GET', path: '/api/projects/ACME', reply: project },
    { method: 'GET', path: '/api/projects/ACME/standing-orders/gaps', reply: () => Response.json([]) },
  ]
  serve(routes)
  const qc = client('admin')
  qc.setQueryData(['project', 'ACME'], server)
  const ui = await mount(qc, <StandingOrdersControls project="ACME" />)
  try {
    // 1. Flip first, request after, and nothing waits on it.
    routes.push({ method: 'PATCH', path: '/api/projects/ACME', reply: patch })
    const sink = input(ui.host, 'data-order', 'kitchen_sink')
    await toggle(sink)
    assert.equal(input(ui.host, 'data-order', 'kitchen_sink').checked, true,
      'kitchen sink flips on the click, before the server answers')
    assert(!input(ui.host, 'data-order', 'kitchen_sink').disabled,
      'the switch is not disabled while its save is in flight')
    assert.match(text(), /saving…/, 'a subtle pending note shows')
    await flush()
    assert.equal(patches.length, 1, 'one PATCH went out')
    server = { ...server, kitchen_sink: true }
    patches[0].ok(server)
    await flush()
    assert.equal(input(ui.host, 'data-order', 'kitchen_sink').checked, true,
      'the server agreed, so it stays on')
    assert.doesNotMatch(text(), /saving…|Could not/, 'no pending note and no alert after success')

    // The Ghost's own checks send traffic of their own, so "everything at
    // once" neither shows them on nor takes their switches away.
    assert(input(ui.host, 'data-order', 'auto_amass').checked, 'the sink shows a scan it forces as on')
    for (const f of ['auto_params', 'auto_graphql', 'auto_shares', 'auto_xss']) {
      const own = input(ui.host, 'data-order', f)
      assert(!own.checked && !own.disabled, `${f} stays off and free to set under the kitchen sink`)
    }
    assert.match(text(), /does NOT turn on hidden parameters, GraphQL, file shares/)

    // Turn it back off for the next cases (succeeding).
    routes.push({ method: 'PATCH', path: '/api/projects/ACME', reply: patch })
    await toggle(input(ui.host, 'data-order', 'kitchen_sink'))
    await flush()
    server = { ...server, kitchen_sink: false }
    patches[1].ok(server)
    await flush()
    assert.equal(input(ui.host, 'data-order', 'kitchen_sink').checked, false)

    // 2. A refusal puts it back and says why, naming the control.
    routes.push({ method: 'PATCH', path: '/api/projects/ACME', reply: patch })
    await toggle(input(ui.host, 'data-order', 'auto_amass'))
    assert.equal(input(ui.host, 'data-order', 'auto_amass').checked, true,
      'amass flips on at once')
    await flush()
    patches[2].refuse(403, 'project admin required')
    await flush()
    assert.equal(input(ui.host, 'data-order', 'auto_amass').checked, false,
      'a refused save is rolled back')
    assert.match(text(), /Could not turn “Amass new domains” on — project admin required/,
      'and the alert names the control and the server’s reason')

    // 3. Last click wins: on, then off; the "off" answers first, the
    //    "on" answers late and must not turn it back on.
    routes.push({ method: 'PATCH', path: '/api/projects/ACME', reply: patch })
    routes.push({ method: 'PATCH', path: '/api/projects/ACME', reply: patch })
    await toggle(input(ui.host, 'data-order', 'auto_amass'))
    await toggle(input(ui.host, 'data-order', 'auto_amass'))
    assert.equal(input(ui.host, 'data-order', 'auto_amass').checked, false,
      'the second click shows at once')
    await flush()
    assert.equal(patches.length, 5, 'both clicks sent a request')
    patches[4].ok({ ...server, auto_amass: false })
    await flush()
    patches[3].ok({ ...server, auto_amass: true })
    await flush()
    assert.equal(input(ui.host, 'data-order', 'auto_amass').checked, false,
      'the late answer to the first click did not overwrite the second')
  } finally {
    await ui.done()
    globalThis.fetch = baseFetch
  }
}

// ------------------------------------------------- a ghost's debug switch
{
  // The page's agent picker is a NATIVE <select>, and react-dom reads
  // `options` off it to mark the chosen one. The fake DOM has no
  // HTMLSelectElement; an empty list is enough for React to set nothing,
  // and nothing here asserts on the picker.
  const make = document.createElement.bind(document)
  ;(document as unknown as { createElement: (t: string) => unknown }).createElement =
    (t: string) => {
      const el = make(t) as unknown as Record<string, unknown>
      if (String(t).toLowerCase() === 'select' && !el.options) el.options = []
      return el
    }
  const agent = {
    id: 7, name: 'edge-01', status: 'online', debug: false,
  } as unknown as GhostAgent
  const patches: ReturnType<typeof held>[] = []
  const routes: Route[] = [
    { method: 'GET', path: '/api/ghosts', reply: () => Response.json([agent]) },
    { method: 'GET', path: '/api/ghosts/debug',
      reply: () => Response.json({ lines: [], debugging: [], keep: 0 }) },
  ]
  serve(routes)
  const qc = client('admin')
  qc.setQueryData(['ghosts', 'ACME'], [agent])
  qc.setQueryData(['ghost-debug', 'ACME', 'all', ''], { lines: [], debugging: [], keep: 0 })
  const ui = await mount(qc, <GhostDebugView project="ACME" />)
  try {
    routes.push({ method: 'PATCH', path: '/api/ghosts/7',
                  reply: () => { const h = held(); patches.push(h); return h.promise } })
    await toggle(input(ui.host, 'data-debug-agent', '7'))
    assert.equal(input(ui.host, 'data-debug-agent', '7').checked, true,
      'the ghost debug switch flips on the click')
    await flush()
    patches[0].refuse(500, 'the ghost table is locked')
    await flush()
    assert.equal(input(ui.host, 'data-debug-agent', '7').checked, false,
      'a failed PATCH is rolled back')
    assert.match(text(), /Could not turn debug logging on for edge-01 — the ghost table is locked/,
      'and the alert names the ghost and the reason')
  } finally {
    await ui.done()
    globalThis.fetch = baseFetch
  }
}

// ---------------------------------------- the Vulns view's verdicts (#552)
//
// A group control over three findings and a control per row, exactly as
// a rollup's expansion lays them out, reading a list the test serves.
{
  const host = 'web.acme.example'
  let rows: Vuln[] = [
    { id: 11, triage: 'needs_investigating' },
    { id: 12, triage: 'needs_investigating' },
    { id: 13, triage: 'false_positive' },
  ].map((r) => ({ ...r, host, title: 'Synthetic finding', severity: 'high',
                  status: 'open', project_code: 'ACME' }) as unknown as Vuln)
  const list = () => Response.json({ items: rows, total: rows.length })
  const posts: ReturnType<typeof held>[] = []
  const patches: ReturnType<typeof held>[] = []
  const bodies: unknown[] = []
  const routes: Route[] = [{ method: 'GET', path: '/api/vulns', reply: list }]
  const seen = serve(routes)
  const qc = client('user')
  function Expansion() {
    const q = useQuery({ queryKey: ['vulns-of-host', 'ACME', host],
                         queryFn: () => api.vulnsForHost('ACME', host) })
    const items = (q.data?.items ?? []).map((v) => ({ id: v.id, triage: v.triage }))
    return (
      <div>
        <div data-group="">
          <TriageButtons group canWrite rows={items} />
        </div>
        {items.map((r) => (
          <div key={r.id} data-row={String(r.id)}>
            <TriageButtons canWrite rows={[r]} />
          </div>
        ))}
      </div>
    )
  }
  const ui = await mount(qc, <Expansion />)
  const row = (id: number) => {
    const el = ui.host.querySelector(`[data-row="${id}"]`)
    assert(el, `no row ${id}`)
    return el as unknown as HTMLElement
  }
  const group = () => ui.host.querySelector('[data-group]') as unknown as HTMLElement
  const chip = (scope: HTMLElement, label: string) => {
    const el = (scope as unknown as { querySelectorAll(s: string): HTMLElement[] })
      .querySelectorAll('[aria-label]')
      // The chip itself (role=button), not the Tooltip's wrapper, which
      // carries an aria-label of its own.
      .find((e) => e.getAttribute('role') === 'button'
                   && (e.getAttribute('aria-label') ?? '').startsWith(label))
    assert(el, `no chip ${label}`)
    return el
  }
  const click = (el: HTMLElement) => act(async () => { el.click() })
  const verdictOfRow = (id: number) => {
    const t = row(id).textContent ?? ''
    return t.startsWith('True positive') ? 'tp' : t.startsWith('False positive') ? 'fp'
      : t.startsWith('Needs investigating') ? 'ni' : t
  }
  try {
    // 1. Group TP: every member flips on the click, before any answer.
    routes.push({ method: 'POST', path: '/api/vulns/triage',
                  reply: () => { const h = held(); posts.push(h); return h.promise } })
    const origFetch = globalThis.fetch
    globalThis.fetch = (async (u: string, init?: RequestInit) => {
      if (init?.body) bodies.push(JSON.parse(String(init.body)))
      return origFetch(u, init)
    }) as typeof fetch
    await click(chip(group(), 'True positive'))
    assert.deepEqual([11, 12, 13].map(verdictOfRow), ['tp', 'tp', 'tp'],
      'the group flips every row at once')
    assert.match(group().textContent ?? '', /^True positive/,
      'and the group itself reads the new verdict')
    assert(ui.host.querySelector('[data-triage-pending]'), 'a subtle pending hint shows')
    await flush()
    assert.equal(posts.length, 1, 'one bulk request for the group')
    assert.deepEqual(bodies[0], { ids: [11, 12, 13], triage: 'true_positive' },
      'naming every member that needed changing')

    // 2. Partial refusal: the server stores 11 and 13, refuses 12.
    rows = rows.map((r) => (r.id === 12 ? r : { ...r, triage: 'true_positive' }))
    const getsBefore = seen.filter((x) => x === 'GET /api/vulns').length
    posts[0].ok({ changed: 2, noted: 0, refused: [12] })
    await flush(); await flush()
    assert.deepEqual([11, 12, 13].map(verdictOfRow), ['tp', 'ni', 'tp'],
      'only the refused finding is put back')
    assert.match(text(),
      /Could not mark 3 findings true positive for 1 of 3 — refused: not found, or this account cannot write to that engagement\. That one has been put back; the other 2 were saved\./,
      'one alert naming how many were refused and why')
    assert.equal((text().match(/Could not/g) ?? []).length, 1, 'exactly one alert')
    assert(seen.filter((x) => x === 'GET /api/vulns').length > getsBefore,
      'the list was refetched, which is what reconciles')
    assert.match(group().textContent ?? '', /^Mixed/, 'the group now reads mixed, as the server has it')

    // 3. Out of order: row 12 FP, then row 12 TP; the TP answers first,
    //    the FP answers late and must not win.
    routes.push({ method: 'PATCH', path: '/api/vulns/12/triage',
                  reply: () => { const h = held(); patches.push(h); return h.promise } })
    routes.push({ method: 'PATCH', path: '/api/vulns/12/triage',
                  reply: () => { const h = held(); patches.push(h); return h.promise } })
    await click(chip(row(12), 'False positive'))
    assert.equal(verdictOfRow(12), 'fp', 'a row flips on its own click')
    await click(chip(row(12), 'True positive'))
    assert.equal(verdictOfRow(12), 'tp', 'and again on the next, without waiting')
    await flush()
    assert.equal(patches.length, 2, 'both clicks sent')
    rows = rows.map((r) => (r.id === 12 ? { ...r, triage: 'true_positive' } : r))
    patches[1].ok({ changed: 1, noted: 0, refused: [] })
    await flush()
    patches[0].ok({ changed: 1, noted: 0, refused: [] })
    await flush(); await flush()
    assert.equal(verdictOfRow(12), 'tp', 'the late answer to the first click did not win')
    assert.match(group().textContent ?? '', /^True positive/, 'the group agrees')
    globalThis.fetch = origFetch
  } finally {
    await ui.done()
    globalThis.fetch = baseFetch
  }
}

// ------------------------------------------- severity reconcile (#552)
//
// The finding window's severity: the pick shows at once, then the
// severity and owner the SERVER returns are what the window holds.
{
  const patches: ReturnType<typeof held>[] = []
  const routes: Route[] = [
    { method: 'GET', path: '/api/vulns', reply: () => Response.json({ items: [], total: 0 }) },
  ]
  serve(routes)
  const qc = client('user')
  qc.setQueryData(['vuln', 5], { id: 5, severity: 'high', severity_source: 'scanner' } as unknown as VulnDetail)
  function SeverityProbe() {
    const opt = useOptimistic()
    const set = useSetSeverity()
    const q = useQuery({ queryKey: ['vuln', 5], queryFn: () => api.vuln(5) })
    const d = q.data as VulnDetail
    return (
      <div>
        <span data-sev={opt.value(severityKey(5), d.severity)}
              data-owner={d.severity_source ?? ''} />
        <button data-pick="low" onClick={() => void set(5, 'low')} />
      </div>
    )
  }
  const ui = await mount(qc, <SeverityProbe />)
  const probe = () => ui.host.querySelector('[data-sev]') as unknown as HTMLElement
  try {
    routes.push({ method: 'PATCH', path: '/api/vulns/5/severity',
                  reply: () => { const h = held(); patches.push(h); return h.promise } })
    await act(async () => {
      (ui.host.querySelector('[data-pick]') as unknown as HTMLElement).click()
    })
    assert.equal(probe().getAttribute('data-sev'), 'low', 'the pick shows at once')
    await flush()
    // The server stored something else than was picked; it wins.
    patches[0].ok({ changed: 1, refused: [], severity: 'medium', severity_source: 'operator' })
    await flush(); await flush()
    assert.equal(probe().getAttribute('data-sev'), 'medium',
      'the window ends on the severity the server returned')
    assert.equal(probe().getAttribute('data-owner'), 'operator',
      'and on the owner it returned (#528)')

    // A refusal puts it back and says so.
    routes.push({ method: 'PATCH', path: '/api/vulns/5/severity',
                  reply: () => { const h = held(); patches.push(h); return h.promise } })
    await act(async () => {
      (ui.host.querySelector('[data-pick]') as unknown as HTMLElement).click()
    })
    await flush()
    patches[1].refuse(403, 'no write access to this finding')
    await flush()
    assert.equal(probe().getAttribute('data-sev'), 'medium', 'a refused change is rolled back')
    assert.match(text(), /Could not set the severity to low — no write access to this finding/,
      'with an alert naming the change and the reason')
  } finally {
    await ui.done()
    globalThis.fetch = baseFetch
  }
}

// A verdict moves the finding counts on other pages too (#12).
{
  const qc = new QueryClient()
  const keys = ['targets', 'target-detail', 'projects', 'project', 'explore']
  for (const k of keys) qc.setQueryData([k, 'ACME'], 1)
  await invalidateTriage(qc)
  for (const k of keys) assert(qc.getQueryState([k, 'ACME'])?.isInvalidated, `${k} is refreshed`)
}

// ------------------------------------------------ the AI task robot
//
// Beside a target or a service: grey when no task is open for its scope, and
// then a click asks for the goal; lit, and opening that one, when there is.
{
  const HOST = 'web01.acme.example'
  function Harness({ scope, label }: { scope: TaskScope; label: string }) {
    return <TargetTaskButton scope={scope} label={label} open={useOpenTasks(scope.project)} />
  }
  const host: TaskScope = { project: 'ACME', host: HOST }
  const web: TaskScope = { ...host, port: 443, protocol: 'tcp', service: 'https' }
  const project = { id: 1, code: 'ACME', agentic_testing: true } as unknown as Project
  const task = (o: Partial<Mission>) => ({
    id: 1, project_code: 'ACME', kind: 'session', target: HOST, service_port: null,
    service_protocol: null, state: 'waiting_approval', open: true, ...o }) as Mission
  const seeded = (role: Parameters<typeof client>[0], pr: Project, open: Mission[]) => {
    const qc = client(role)
    qc.setQueryData(['project', 'ACME'], pr)
    qc.setQueryData(['agent-missions', 'ACME', 'open'], open)
    return qc
  }
  const robot = async (qc: QueryClient, scope: TaskScope, label: string, name: string,
                       then: (b: HTMLInputElement) => Promise<void> | void) => {
    const ui = await mount(qc, <Harness scope={scope} label={label} />)
    try { await then(input(ui.host, 'aria-label', name) as HTMLInputElement) } finally { await ui.done() }
  }

  await robot(seeded('readonly', project, []), host, HOST, `AI task on ${HOST}`,
    (b) => assert.equal(b.disabled, true, 'a reader may not start a task'))
  await robot(seeded('readonly', project, [task({})]), host, HOST, `AI task on ${HOST} (open)`,
    (b) => assert.equal(b.disabled, false, 'but may open one'))
  const off = { ...project, agentic_testing: false }
  await robot(seeded('admin', off, []), host, HOST, `AI task on ${HOST} (off)`,
    (b) => assert.equal(b.disabled, false, 'an admin is taken to where it is turned on'))
  await robot(seeded('user', off, []), host, HOST, `AI task on ${HOST} (off)`,
    (b) => assert.equal(b.disabled, true, 'nobody else is'))
  await robot(seeded('user', project, []), host, HOST, `AI task on ${HOST}`, (b) =>
    assert.equal(b.disabled, false, 'a writer may start one'))

  // Each scope has its own: a task on one service is not one on the host.
  const onWeb = [task({ service_port: 443, service_protocol: 'tcp' })]
  await robot(seeded('user', project, onWeb), host, HOST, `AI task on ${HOST}`, () => {})
  await robot(seeded('user', project, onWeb), web, `${HOST}:443`, `AI task on ${HOST}:443 (open)`, () => {})
  await robot(seeded('user', project, onWeb), { ...web, protocol: 'udp' }, `${HOST}:443`,
    `AI task on ${HOST}:443`, () => {})

  assert(startingGoal(host).includes(HOST) && startingGoal(web).includes(`https on port 443/tcp of ${HOST}`),
    'the goal names what the task is on')
  assert(!startingGoal({ ...web, service: 'UNKNOWN' }).includes('UNKNOWN'), 'and no name nobody knows')
  assert.deepEqual([LIMITS.turns, LIMITS.minutes, LIMITS.tokens, LIMITS.passes], ['500', '240', '', '5'])
  assert.equal(limitsBody(LIMITS).max_tokens, 0, 'no token limit is sent as 0')
  assert(limitsOk(LIMITS))
  for (const bad of [{ passes: '11' }, { passes: '' }, { turns: '0' }, { minutes: '1.5' }, { tokens: '-1' }]) {
    assert(!limitsOk({ ...LIMITS, ...bad }), `${JSON.stringify(bad)} is not started`)
  }
}

console.log('Optimistic toggles: immediate flip, rollback with an alert, and last click wins — standing orders, ghost debug and Vulns verdicts (group, partial refusal, out of order) and severity reconcile, passed.')
console.log('AI task robot: off, reader, open and per-scope states, goals and limits, passed.')
process.exit(0)
