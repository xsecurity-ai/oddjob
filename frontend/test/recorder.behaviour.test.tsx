import { newContainer, resetSockets, socketList, holdStartReply } from './fake-dom'
import { strict as assert } from 'node:assert'
import { createRoot } from 'react-dom/client'
import { act } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { RecorderDialog } from '../src/components/RecorderDialog'
import { AccountRecordingsDialog } from '../src/components/AccountRecordingsDialog'
import { TestAccountsView } from '../src/views/TestAccountsView'
import { AuthProvider } from '../src/lib/auth'
import type { AccountRecording, TestAccount } from '../src/lib/api'
import { savedRecordingId } from '../src/lib/recorder'
import { built } from './rfb-stub'

const account: TestAccount = {
  id: 4, label: 'ACME user', origin: 'https://app.acme.example', kind: 'signin',
  state: 'unrecorded', state_detail: null, checked_at: null, retired_at: null,
  target_id: null, recorded: false, repeatable: false, secrets: [], session: null,
  created_at: '2026-01-01T00:00:00Z',
}
const flush = () => act(async () => { await new Promise((done) => setTimeout(done, 10)) })
const socket = (route: string) => socketList().findLast((s) => new URL(s.url).pathname.endsWith(route))!
const dialog = () => [...document.body.querySelectorAll('[role="dialog"]')].at(-1)!
const button = (label: string) => [...dialog().querySelectorAll('button')]
  .find((item) => item.textContent?.trim() === label)
async function click(label: string) {
  const target = button(label)
  assert(target && !target.disabled, `${label} must be available`)
  await act(async () => { target.click() })
  await flush()
}

async function scenario(run: (fixture: {
  render: (row?: TestAccount | null) => Promise<void>; saved: (number | null)[];
  historyOpens: boolean[]; closes: () => number
}) => Promise<void>, initial: TestAccount | null = account) {
  resetSockets()
  built.length = 0
  const host = newContainer()
  const root = createRoot(host)
  const query = new QueryClient()
  const saved: (number | null)[] = []
  const historyOpens: boolean[] = []
  let closed = 0
  const render = async (row: TestAccount | null = initial) => {
    await act(async () => root.render(
      <QueryClientProvider client={query}>
        <RecorderDialog project="ACME" open account={row ?? undefined} existing={[account]}
          onClose={() => { closed++ }} onSaved={(receipt, show) => {
            saved.push(savedRecordingId(receipt))
            historyOpens.push(show)
          }} />
      </QueryClientProvider>,
    ))
  }
  try {
    await render()
    await run({ render, saved, historyOpens, closes: () => closed })
  } finally {
    await act(async () => root.unmount())
    host.parentNode?.removeChild(host)
    query.clear()
  }
}

async function openControl() {
  await click('Open browser')
  const control = socket('/live')
  assert(control, 'control socket opened')
  assert.equal(control.sent[0], '{"t":"auth","token":"tok-1"}')
  assert(!control.url.includes('tok-1'))
  await act(async () => control.recv('{"t":"hello","job":7}'))
  return control
}

await scenario(async ({ render, saved, historyOpens, closes }) => {
  const control = await openControl()
  assert(!socket('/desktop'), 'the viewer waits until the relay is authorized')
  assert.equal(button('Finish recording')?.disabled, true)
  await act(async () => control.recv('{"t":"attached","agent":3}'))
  // Let the lazy module load. The exact ordering of ready and binary below
  // is synchronous: no event or microtask may run between the two frames.
  await import('./rfb-stub')
  await flush()
  const desktop = socket('/desktop')
  assert(desktop, 'attached must mount the viewer before RFB connects')
  assert.equal(desktop.sent[0], '{"t":"auth","token":"tok-1"}')
  assert.match(dialog().textContent ?? '', /Connecting to the browser/)
  const banner = new ArrayBuffer(12)
  await act(async () => {
    desktop.recv('{"t":"ready","job":7}')
    desktop.recv(banner)
  })
  assert.equal(built.length, 1)
  const view = built[0]
  assert.equal(view.sock, desktop)
  assert.equal(desktop.binaryType, 'arraybuffer')
  assert.deepEqual(view.received, [banner])
  assert.equal(view.scaleViewport, true)
  assert.equal(view.resizeSession, false)
  assert(!view.listeners.has('clipboard'))
  await act(async () => view.fire('connect'))
  assert.doesNotMatch(dialog().textContent ?? '', /Connecting to the browser/)
  await render({ ...account, id: 5, label: 'List refreshed', origin: 'https://other.acme.example' })
  assert.equal(socketList().length, 2, 'connect and account refresh preserve mounted sockets')
  await act(async () => {
    dialog().dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    const backdrop = document.body.querySelector('.MuiDialog-container')!
    assert(backdrop)
    backdrop.dispatchEvent(new window.MouseEvent('mousedown', { bubbles: true }))
    backdrop.dispatchEvent(new window.MouseEvent('click', { bubbles: true }))
  })
  assert.equal(closes(), 0)
  await act(async () => control.recv('{"t":"trace","events":3,"dropped":1}'))
  assert.match(dialog().textContent ?? '', /3 events captured/)
  assert.equal(button('Finish recording')?.disabled, false)
  await act(async () => view.fire('disconnect', false))
  assert.match(dialog().textContent ?? '', /cannot be reattached/)
  assert(!button('Open desktop again'))
  assert(desktop.closed)
  await click('Finish recording')
  assert.match(dialog().textContent ?? '', /Finishing recording/)
  assert.deepEqual(control.sent.slice(1).map((frame) => JSON.parse(frame)), [
    { t: 'finish' }, { t: 'save', label: 'ACME user', kind: 'signin' },
  ])
  await act(async () => control.recv('{"t":"saved","recording_id":77,"account_id":4,"recording_kind":"signin","has_trace":true,"trace_events":9,"trace_dropped":2}'))
  assert.match(dialog().textContent ?? '', /Recording #77 saved/)
  assert.match(dialog().textContent ?? '', /9 events stored · 2 omitted/)
  await click('Open recordings')
  assert.deepEqual(saved, [4], 'receipt routes to the saved account, not the recording ID')
  assert.deepEqual(historyOpens, [true])
})

await scenario(async () => {
  assert.equal(button('Sign in — an account that exists')?.getAttribute('aria-pressed'), 'true')
  await click('Sign up — creates the account')
  assert.equal(button('Sign up — creates the account')?.getAttribute('aria-pressed'), 'true')
}, null)

await scenario(async () => {
  const control = await openControl()
  await click('Cancel')
  assert.equal(control.sent.at(-1), '{"t":"stop"}')
  assert(control.closed)
})

await scenario(async () => {
  const release = holdStartReply()
  try {
    await click('Open browser')
    assert(!socket('/live'), 'POST still pending')
    await click('Cancel')
    assert.match(dialog().textContent ?? '', /Cancelled/)
  } finally {
    await act(async () => release())
  }
  await flush()
  const late = socket('/live')
  assert.deepEqual(late?.sent.map((frame) => JSON.parse(frame).t), ['auth', 'stop'])
  assert(late.closed)
  assert(!socket('/desktop'))
})

const baseFetch = globalThis.fetch
const fixtureRecording: AccountRecording = {
  id: 77, account_id: 4, kind: 'signin', state: 'done', has_trace: true,
  started_at: '2026-01-01T10:00:00Z', closed_at: '2026-01-01T10:02:00Z', trace_at: null,
  trace_events: 8, trace_dropped: 2, validation: 'none', replay_task_id: null,
}
const sentinel = 'synthetic-test-value'
const trace = { events: [{ kind: 'input', value: sentinel }, {
  kind: 'http', request_body: 'synthetic-request', response_body: 'synthetic-response',
}], dropped: 2 }

async function historyScenario(writable: boolean, run: (client: QueryClient, calls: {
  offset: string[]; opened: number[]; posts: unknown[]; traces: AbortSignal[]; reviews: unknown[];
  finish: (validation: AccountRecording['validation']) => void; refuse: () => void; refuseReview: () => void
}) => Promise<void>) {
  const calls = { offset: [] as string[], opened: [] as number[], posts: [] as unknown[], traces: [] as AbortSignal[], reviews: [] as unknown[] }
  let validation: AccountRecording['validation'] = 'none'
  let refuse = false
  let refuseReview = false
  globalThis.fetch = async (url, options) => {
    const path = new URL(String(url), 'http://oddjob.acme.example')
    assert.equal(path.searchParams.get('project'), 'ACME')
    if (path.pathname.endsWith('/recordings')) {
      assert.equal(path.searchParams.get('account_id'), '4')
      assert.equal(path.searchParams.get('limit'), '20')
      const offset = path.searchParams.get('offset')!
      calls.offset.push(offset)
      const row = offset === '0' ? { ...fixtureRecording, id: 80, kind: 'signup' }
        : { ...fixtureRecording, validation, replay_task_id: validation === 'none' ? null : 501,
            validation_detail: validation === 'unknown' ? 'The application asked for MFA or a one-time code.' : null }
      return Response.json({ items: [row], next_offset: offset === '0' ? 20 : null, returned: 1, offset: Number(offset), limit: 20 })
    }
    if (path.pathname.endsWith('/review')) {
      assert(writable)
      assert.equal(path.pathname, '/api/credentials/accounts/recordings/77/review')
      assert.equal(options?.method, 'POST')
      calls.reviews.push(JSON.parse(String(options?.body)))
      if (refuseReview) return Response.json({ detail: sentinel }, { status: 422 })
      return Response.json({ steps: [{ fill: 0, name: 'account.password' }, { click: 2 }, { check: 5 }], summary: [sentinel] })
    }
    if (path.pathname.endsWith('/signin')) {
      assert(writable)
      assert.equal(path.pathname.split('/').at(-2), '77', 'prepare targets the older sign-in, not signup')
      assert.equal(options?.method, 'POST')
      calls.posts.push(JSON.parse(String(options?.body)))
      if (refuse) return Response.json({ detail: 'Could not identify exactly one username field and one password field. Use explicit trace indices to derive the sign-in instead.' }, { status: 422 })
      validation = 'pending'
      return Response.json({ task_id: 501, validation, account: { ...account, validation, recorded: true, repeatable: true } })
    }
    assert(writable)
    assert.equal(options?.cache, 'no-store')
    assert(options?.signal)
    calls.traces.push(options.signal)
    calls.opened.push(Number(path.pathname.split('/').at(-1)))
    return Response.json({ ...fixtureRecording, trace })
  }
  const host = newContainer()
  const root = createRoot(host)
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  try {
    await act(async () => root.render(<QueryClientProvider client={client}>
      <AccountRecordingsDialog project="ACME" account={account} writable={writable} onClose={() => {}} onQueued={() => {}} />
    </QueryClientProvider>))
    await flush()
    await run(client, { ...calls, finish: (v) => { validation = v }, refuse: () => { refuse = true }, refuseReview: () => { refuseReview = true } })
  } finally {
    await act(async () => root.unmount())
    host.remove()
    client.clear()
    globalThis.fetch = baseFetch
  }
}

await historyScenario(true, async (client, calls) => {
  assert.match(dialog().textContent ?? '', /Recording #80 · Sign up/)
  assert(!button('Prepare and test sign-in'))
  assert(!button('Review with agent'))
  assert.deepEqual(calls.opened, [], 'listing metadata does not fetch trace data')
  await click('Older recordings')
  assert.match(dialog().textContent ?? '', /Recording #77 · Sign in/)
  assert.deepEqual(calls.offset.slice(0, 2), ['0', '20'])
  assert.match(dialog().textContent ?? '', /8 events stored · 2 omitted/)
  await click('View trace')
  assert.deepEqual(calls.opened, [77])
  assert(!document.body.textContent?.includes(sentinel), 'trace field hidden after fetch')
  await click('Reveal details')
  assert.match(dialog().textContent ?? '', new RegExp(sentinel))
  assert(!navigator.clipboard)
  let temporary: (HTMLElement & { value: string }) | null = null
  const docs = document as Document & { execCommand?: (command: string) => boolean }
  docs.execCommand = (command) => {
    assert.equal(command, 'copy')
    temporary = document.activeElement as typeof temporary
    assert.equal(temporary?.tagName, 'TEXTAREA')
    assert.equal(temporary?.value, sentinel)
    return true
  }
  await click('Copy value')
  assert.equal(document.querySelector('textarea'), null)
  assert.equal((temporary as HTMLTextAreaElement | null)?.value, '')
  assert.match(dialog().textContent ?? '', /Copied/)
  docs.execCommand = () => false
  await click('Copy value')
  assert.match(dialog().textContent ?? '', /Could not copy automatically/)
  await click('HTTP traffic')
  assert(!document.body.textContent?.includes(sentinel))
  await click('Reveal details')
  assert.match(dialog().textContent ?? '', /synthetic-request/)
  assert.match(dialog().textContent ?? '', /synthetic-response/)
  await click('Close trace')
  assert(!document.body.textContent?.includes(sentinel))
  assert(!document.body.textContent?.includes('synthetic-response'))
  assert(calls.traces[0].aborted)
  assert(!JSON.stringify(client.getQueryCache().getAll().map((q) => q.state.data)).includes(sentinel))
  assert.deepEqual(calls.posts, [], 'view and copy are never sign-in actions')
  await click('Prepare and test sign-in')
  assert.match(dialog().textContent ?? '', /submit the credentials from recording #77 to this application in a fresh browser/)
  assert.deepEqual(calls.posts, [], 'confirmation required')
  await click('Queue fresh sign-in test')
  assert.deepEqual(calls.posts, [{ auto: true, account_id: 4, label: 'ACME user' }])
  assert.match(dialog().textContent ?? '', /Test pending · Ghost task #501/)
  calls.finish('passed')
  await act(async () => { await new Promise((done) => setTimeout(done, 2650)) })
  await flush()
  assert.match(dialog().textContent ?? '', /Validation: Passed/, 'pending validation polls without operator input')
  for (const status of ['failed', 'unknown'] as const) {
    calls.finish(status)
    await act(async () => { await client.invalidateQueries({ queryKey: ['test-account-recordings', 'ACME', 4] }) })
    await flush()
    assert.match(dialog().textContent ?? '', new RegExp(`Validation: ${{ passed: 'Passed', failed: 'Failed', unknown: 'Inconclusive' }[status]}`))
  }
  assert.match(dialog().textContent ?? '', /The application asked for MFA/)
  calls.refuse()
  await click('Prepare and test sign-in')
  await click('Queue fresh sign-in test')
  assert.match(dialog().textContent ?? '', /Could not identify exactly one username field/)
  assert.match(dialog().textContent ?? '', /No test was queued.*authorized agent/)
})

await historyScenario(true, async (_, calls) => {
  await click('Older recordings')
  await click('View trace')
  await click('Review with agent')
  assert(calls.traces[0].aborted, 'review closes the raw trace viewer')
  assert.match(dialog().textContent ?? '', /limited metadata.*configured model.*does not contact the application/)
  assert.deepEqual(calls.reviews, [], 'review requires separate consent')
  await click('Send for review')
  assert.deepEqual(calls.reviews, [{}])
  assert.deepEqual(calls.posts, [], 'review does not queue a test')
  assert.match(dialog().textContent ?? '', /Fill a recorded field · Event 0.*Click a recorded control · Event 2.*Check for a signed-in marker · Event 5/)
  assert(!document.body.textContent?.includes(sentinel), 'only fixed labels and event references are rendered')
  await click('Test reviewed sign-in')
  assert.match(dialog().textContent ?? '', /submit the credentials from recording #77 to this application.*last working flow and session are preserved/)
  assert.deepEqual(calls.posts, [], 'reviewed tests require their own confirmation')
  await click('Cancel')
  assert.match(dialog().textContent ?? '', /Sign-in draft/)
  await click('Test reviewed sign-in')
  await click('Queue fresh sign-in test')
  assert.deepEqual(calls.posts, [{ steps: [{ fill: 0, name: 'account.password' }, { click: 2 }, { check: 5 }] }])
  assert.match(dialog().textContent ?? '', /Test pending · Ghost task #501/)
})

await historyScenario(true, async (_, calls) => {
  await click('Older recordings')
  calls.refuseReview()
  await click('Review with agent')
  await click('Send for review')
  assert.match(dialog().textContent ?? '', /No test was queued.*MCP agent/)
  assert(!document.body.textContent?.includes(sentinel), 'raw review errors stay hidden')
  assert.deepEqual(calls.posts, [])
  await click('Use automatic preparation')
  assert.match(dialog().textContent ?? '', /Prepare and test sign-in/)
  assert.deepEqual(calls.posts, [], 'fallback also requires confirmation')
})

await historyScenario(false, async (_, calls) => {
  await click('Older recordings')
  assert.equal(button('View trace')?.disabled, true)
  assert.equal(button('Prepare and test sign-in')?.disabled, true)
  assert.equal(button('Review with agent')?.disabled, true)
  assert.deepEqual(calls.opened, [])
  assert.deepEqual(calls.posts, [])
  assert.deepEqual(calls.reviews, [])
})

const mountRenewal = async (exposeReplayActive: boolean) => {
  const legacyFlow: TestAccount = { ...account, recorded: true, repeatable: true, validation: 'none',
    readiness: 'runnable', can_renew: true }
  let state: 'idle' | 'active' | 'finished' = 'idle'
  let reads = 0
  const row = (): TestAccount => ({
    ...legacyFlow,
    can_renew: state === 'idle', // After the task ends, simulate a missing seal key.
    replay_active: exposeReplayActive ? state === 'active' : undefined,
    checked_at: state === 'finished' ? '2026-01-01T10:03:00Z' : null,
    session: state === 'finished' ? { state: 'valid', obtained_at: '2026-01-01T10:03:00Z', expires_at: null } : null,
  })
  globalThis.fetch = async (url, options) => {
    const path = new URL(String(url), 'http://oddjob.acme.example')
    assert.equal(path.searchParams.get('project'), 'ACME')
    if (path.pathname.endsWith('/renew')) {
      assert.equal(options?.method, 'POST')
      state = 'active'
      return Response.json({ task_id: 101, account: row() })
    }
    assert.equal(path.pathname, '/api/credentials/accounts')
    reads++
    return Response.json([row()])
  }
  const host = newContainer()
  const root = createRoot(host)
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } })
  client.setQueryData(['setup-required', 0], { setup_required: false })
  client.setQueryData(['me', 0], { user: { username: 'synthetic' }, projects: { ACME: 'user' } })
  const renew = () => [...host.querySelectorAll('button')].find((button) => button.textContent === 'Renew')!
  try {
    await act(async () => root.render(<QueryClientProvider client={client}>
      <AuthProvider><TestAccountsView project="ACME" /></AuthProvider>
    </QueryClientProvider>))
    await flush()
    assert(renew() && !renew().disabled, 'legacy flow supports ordinary renewal')
    await act(async () => renew().click())
    await flush()
    assert(renew().disabled, 'active renewal disables duplicate work')
    assert.match(host.textContent ?? '', /Renewal task 101 queued/)
    state = 'finished'
    await act(async () => { await new Promise((done) => setTimeout(done, 2650)) })
    await flush()
    assert.match(host.textContent ?? '', /expiry unknown/, 'ordinary renewal refreshes the session even when validation stays none')
    assert(renew().disabled, 'missing seal key blocks renewal')
    const afterFinish = reads
    await act(async () => { await new Promise((done) => setTimeout(done, 2650)) })
    assert.equal(reads, afterFinish, 'missing key by itself never keeps polling')
  } finally {
    await act(async () => root.unmount())
    host.remove()
    client.clear()
    globalThis.fetch = baseFetch
  }
}
await mountRenewal(true)
await mountRenewal(false)

console.log('Recorder behavior: RFB, saved receipt, cancellation, scoped history, private trace and HTTP copy, preparation, reviewed sign-in, validation, and renewal polling passed.')

process.exit(0)
