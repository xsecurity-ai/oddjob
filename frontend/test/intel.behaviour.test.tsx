import { newContainer } from './fake-dom'
import { strict as assert } from 'node:assert'
import { createRoot } from 'react-dom/client'
import { act } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { IntelChangeDialog } from '../src/components/IntelChangeDialog'
import { TargetIntel } from '../src/components/TargetIntel'
import { AuthProvider } from '../src/lib/auth'

const path = '/targets/42/intel/config/Containerfile'
const file = { file_id: 301, target_id: 42, host: 'portal.acme.example', projects: ['ACME'], path, version: '301:7' }
const writes: { expected: string; body: string }[] = []
const realFetch = globalThis.fetch
globalThis.fetch = async (input, init) => {
  const url = new URL(String(input), 'https://oddjob.example')
  assert.equal(url.searchParams.get('project'), 'ACME')
  if (url.pathname === '/api/intel/read') {
    const text = writes.length ? 'A teammate updated this.' : 'Common starting point.'
    return Response.json({ ...file, version: writes.length ? '301:8' : file.version,
      bytes: text.length, lines: [[1, text]], more: false, next_line: null, next_char_offset: null })
  }
  assert.equal(url.pathname, '/api/intel/42/changes')
  const { changes } = JSON.parse(String(init?.body))
  assert.equal(changes[0].path, path, 'the extensionless filename reaches the write unchanged')
  writes.push({ expected: changes[0].expected, body: changes[0].body })
  if (writes.length === 1) return Response.json({ detail: 'Current version: 301:8' }, { status: 409 })
  return Response.json({ changed: [{ ...file, version: '301:9' }] })
}

const host = newContainer()
const root = createRoot(host)
const query = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 }, mutations: { gcTime: 0 } } })
const dialog = () => [...document.body.querySelectorAll('[role="dialog"]')].at(-1)!
const button = (label: string) => [...dialog().querySelectorAll('button')].find((b) => b.textContent?.trim() === label)
const flush = () => act(async () => { await new Promise((done) => setTimeout(done, 15)) })
async function click(label: string) {
  const b = button(label)
  assert(b && !b.disabled, `${label} must be available`)
  await act(async () => b.click())
  await flush()
}
let saved: string | undefined
try {
  await act(async () => root.render(<QueryClientProvider client={query}>
    <IntelChangeDialog target={42} project="ACME" action={{ kind: 'edit', file }}
      onClose={() => {}} onSaved={(changed) => { saved = changed?.version }} />
  </QueryClientProvider>))
  await flush()
  await click('Review change')
  await click('Edit file')
  assert.deepEqual(writes, [{ expected: '301:7', body: 'Common starting point.' }])
  assert.equal(button('Edit file')?.disabled, true, 'a conflict cannot be retried unchanged')
  await click('Reload latest for comparison (keep draft)')
  assert.equal(writes.length, 1, 'reload reads but never writes')
  await click('Review change')
  assert.match(dialog().textContent ?? '', /− A teammate updated this\./)
  assert.match(dialog().textContent ?? '', /\+ Common starting point\./)
  await click('Edit file')
  assert.deepEqual(writes[1], { expected: '301:8', body: 'Common starting point.' })
  assert.equal(saved, '301:9')
} finally {
  await act(async () => root.unmount())
  host.parentNode?.removeChild(host)
  query.clear()
  globalThis.fetch = realFetch
}
console.log('Target Intel editor conflict, explicit reload, review and versioned retry passed.')

const guideHost = newContainer()
const guideRoot = createRoot(guideHost)
const guidePath = '/targets/42/intel/AGENTS.md'
const readmePath = '/targets/42/intel/README.md'
const guide = { ...file, path: guidePath, file_id: null, revision: null, version: 'system', system: true, read_only: true, title: 'How to use Intel' }
const readme = { ...file, path: readmePath, file_id: null, revision: null, version: 'absent', title: 'README.md' }
const guideText = 'Keep a concise record. <img src="https://acme.example/image.png">'
const reads: string[] = []
globalThis.fetch = async (input, init) => {
  assert(!init?.method || init.method === 'GET', 'opening the guide does not write')
  const url = new URL(String(input), 'https://oddjob.example')
  if (url.pathname === '/api/auth/setup-required') return Response.json({ setup_required: false })
  if (url.pathname === '/api/auth/me') return Response.json({ user: {}, projects: { ACME: 'admin' } })
  assert.equal(url.searchParams.get('project'), 'ACME')
  if (url.pathname === '/api/intel/ls') {
    assert.equal(url.searchParams.get('path'), '/targets/42/intel/')
    return Response.json({ items: [readme, guide], more: false, next_cursor: null })
  }
  assert.equal(url.pathname, '/api/intel/read')
  assert.equal(url.searchParams.has('file_id'), false, 'virtual files are addressed by path')
  const name = url.searchParams.get('path')
  assert(name === guidePath || name === readmePath)
  reads.push(name)
  const isGuide = name === guidePath
  return Response.json({ ...(isGuide ? guide : readme), bytes: isGuide ? guideText.length : 0,
    lines: isGuide ? [[1, guideText]] : [], more: false, next_line: null, next_char_offset: null })
}
const guideButton = (label: string) => [...guideHost.querySelectorAll('button')].find((b) => b.textContent?.trim() === label)
async function open(label: string) {
  const b = guideButton(label)
  assert(b && !b.disabled, `${label} must be available`)
  await act(async () => b.click())
  await flush()
}
try {
  await act(async () => guideRoot.render(<QueryClientProvider client={query}><AuthProvider>
    <TargetIntel target={{ id: 42, host: file.host, notes: null }} project="ACME" findings={[]} />
  </AuthProvider></QueryClientProvider>))
  await flush()
  assert.match(guideHost.textContent ?? '', /How to use Intel/, 'the root listing names the guide')
  await open('Intel guide (AGENTS.md)')
  assert.deepEqual(reads, [guidePath])
  assert((guideHost.textContent ?? '').includes(guideText), 'renders current application text')
  assert.equal(guideHost.querySelector('img'), null, 'guide text is inert')
  assert.match(guideHost.textContent ?? '', /Application-owned guide/)
  assert.doesNotMatch(guideHost.textContent ?? '', /Not yet written|This file is blank/)
  for (const label of ['Edit', 'Write README', 'Move', 'Remove', 'History', 'Review restore', 'Permanently purge']) {
    assert.equal(guideButton(label), undefined, `${label} is hidden even for an admin`)
  }
  await open('README.md')
  assert.deepEqual(reads, [guidePath, readmePath])
  assert(guideButton('Write README'), 'the virtual README is still editable')
  assert.match(guideHost.textContent ?? '', /Not yet written/)
} finally {
  await act(async () => guideRoot.unmount())
  guideHost.remove()
  query.clear()
  globalThis.fetch = realFetch
}
console.log('Target Intel guide discovery, inert text, read-only actions and distinct README passed.')
process.exit(0)
