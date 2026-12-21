import { newContainer } from './fake-dom'
import { strict as assert } from 'node:assert'
import { createRoot } from 'react-dom/client'
import { act } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { IntelChangeDialog } from '../src/components/IntelChangeDialog'
import { TargetIntel } from '../src/components/TargetIntel'
import { AuthProvider } from '../src/lib/auth'
import { IntelView } from '../src/views/IntelView'
import type { Route } from '../src/lib/route'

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

const libraryHost = newContainer()
const libraryRoot = createRoot(libraryHost)
const libraryPath = '/targets/42/intel/'
const folderPath = libraryPath + 'notes/'
const overview = { ...file, path: folderPath + 'overview.md', title: 'Reading guide' }
const requests: string[] = []
globalThis.fetch = async (input, init) => {
  const url = new URL(String(input), 'https://oddjob.example')
  assert.equal(url.searchParams.get('project'), 'ACME')
  if (url.pathname === '/api/intel/find') {
    assert.equal(init?.method, 'POST')
    requests.push('search')
    return Response.json({ items: [overview], next_cursor: null, more: false })
  }
  assert(!init?.method || init.method === 'GET')
  const path = url.searchParams.get('path')
  requests.push(path ?? `file:${url.searchParams.get('file_id')}`)
  const listing = (items: unknown[], readme_preview?: string) => Response.json({ items, readme_preview, more: false, next_cursor: null })
  if (url.pathname === '/api/intel/ls') {
    if (path === '/targets') return listing([{ ...file, type: 'directory', path: '/targets/42/' }])
    if (path === libraryPath) return listing([{ type: 'directory', path: folderPath }], 'Start with the notes.')
    if (path === folderPath) return listing([overview])
  }
  if (url.pathname === '/api/intel/read' && url.searchParams.get('file_id') === '301') {
    return Response.json({ ...overview, lines: [[1, '# Ordinary document text.'], [2, '[reference](https://example.com) ![image](https://example.com/image.png)']],
      more: false, next_line: null, next_char_offset: null })
  }
  assert.fail(`Unexpected request: ${url}`)
}
try {
  const mount = (route: Route = { view: 'intel', project: 'ACME' }) => libraryRoot.render(<QueryClientProvider client={query}>
    <IntelView route={route} onNavigate={mount} />
  </QueryClientProvider>)
  const openRow = async (label: string) => {
    const row = [...libraryHost.querySelectorAll('button')].find((b) => b.textContent?.includes(label))
    assert(row && !row.disabled, `Can open ${label}`)
    await act(async () => row.click())
    await flush()
  }
  await act(async () => mount())
  await flush()
  assert.deepEqual(requests, ['/targets'], 'Browse lists visible targets without a query or per-target fetches')
  await openRow(file.host)
  assert.match(libraryHost.textContent ?? '', /Start with the notes/)
  await openRow('notes')
  await openRow('Reading guide')
  assert.match(libraryHost.textContent ?? '', /Ordinary document text/)
  assert.equal(libraryHost.querySelector('a'), null, 'Markdown links are inert in the library')
  assert.equal(libraryHost.querySelector('img'), null, 'the reader does not fetch remote images')
  assert.deepEqual(requests, ['/targets', libraryPath, folderPath, 'file:301'])
  await act(async () => mount({ view: 'intel', project: 'ACME', tab: 'intel-search' }))
  await act(async () => libraryHost.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })))
  await flush()
  const searchPanel = libraryHost.querySelector('[id="intel-search"]')!
  const hit = [...searchPanel.querySelectorAll('button')].find((b) => b.textContent === overview.title)
  assert(hit, 'the search has a selectable hit')
  await act(async () => hit.click())
  await flush()
  assert.match(libraryHost.querySelector('[aria-label="Document reader"]')?.textContent ?? '', /Ordinary document text/)
  await act(async () => mount({ view: 'intel', project: 'ACME', tab: 'intel-search' }))
  assert.equal(libraryHost.querySelector('[id="intel-search"]'), searchPanel, 'navigation back keeps the results mounted')
  assert.equal(requests.filter((r) => r === 'search').length, 1, 'returning does not rerun the search')
} finally {
  await act(async () => libraryRoot.unmount())
  libraryHost.remove()
  query.clear()
  globalThis.fetch = realFetch
}
console.log('Intel library browses targets, folders, and documents without searching.')
process.exit(0)
