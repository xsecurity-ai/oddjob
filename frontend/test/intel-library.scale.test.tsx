import { newContainer } from './fake-dom'
import { strict as assert } from 'node:assert'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { IntelLibrary } from '../src/components/IntelLibrary'
import type { Route } from '../src/lib/route'

// Exercise the real React Query pagination and router callbacks without making
// any network requests. The fake DOM tracks focus and scroll events, not layout.
const host = newContainer()
const root = createRoot(host)
const query = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
const originalFetch = globalThis.fetch
const requests: string[] = []
const pageSize = 20
const total = 1000
const targetPath = '/targets/1000/intel/'
const file = { path: `${targetPath}overview.md`, file_id: 11, target_id: 1000, host: 'archive-1000.example', projects: ['Library'], version: '11:1', title: 'Overview' }
let refreshDenied = false
let continuationStatus = 500
let pagedRead = false
globalThis.fetch = async (input, init) => {
  assert(!init?.method || init.method === 'GET', 'library requests are read-only')
  const url = new URL(String(input), 'https://library.example')
  assert.equal(url.searchParams.get('project'), 'Library')
  const path = url.searchParams.get('path')
  if (refreshDenied) return Response.json({ detail: 'Unavailable' }, { status: 404 })
  if (url.pathname === '/api/intel/ls' && path === '/targets') {
    const start = Number(url.searchParams.get('cursor') ?? '0')
    requests.push(`targets:${start}`)
    const end = Math.min(start + pageSize, total)
    return Response.json({ items: Array.from({ length: end - start }, (_, i) => {
      const target_id = start + i + 1
      return { type: 'directory', target_id, path: `/targets/${target_id}/`, host: `archive-${target_id}.example`, projects: ['Library'] }
    }), more: end < total, next_cursor: end < total ? String(end) : null })
  }
  if (url.pathname === '/api/intel/ls' && path === targetPath) {
    requests.push('selected-folder')
    return Response.json({ items: [file], more: false, next_cursor: null })
  }
  if (url.pathname === '/api/intel/read' && url.searchParams.get('file_id') === '11') {
    requests.push('selected-document')
    const line = Number(url.searchParams.get('start_line') ?? 1)
    if (line === 2 && pagedRead) return Response.json({ detail: 'Unavailable' }, { status: continuationStatus })
    const text = line === 9 ? 'Later search match.' : String.raw`Library overview. C:\notes\today \*literal\* [Reference](https://docs.example)`
    return Response.json({ ...file, lines: [[line, text]], more: pagedRead, next_line: pagedRead ? 2 : null, next_char_offset: null })
  }
  assert.fail(`Unexpected request: ${url}`)
}

const flush = () => act(async () => { await new Promise((resolve) => setTimeout(resolve, 5)) })
const mount = (intelBrowse?: Route['intelBrowse']) => root.render(<QueryClientProvider client={query}>
  <IntelLibrary active route={{ view: 'intel', project: 'Library', intelBrowse }} onSelect={mount} />
</QueryClientProvider>)
function pane(label: string) {
  const node = host.querySelector<HTMLElement>(`[aria-label="${label}"]`)
  assert(node, `${label} pane exists`)
  return node
}
async function click(parent: HTMLElement, label: string) {
  const button = [...parent.querySelectorAll('button')].find((b) => b.textContent?.trim() === label)
  assert(button && !button.disabled, `${label} is available`)
  await act(async () => button.click())
  await flush()
}
try {
  await act(async () => mount())
  await flush()
  const targets = pane('Targets')
  assert.equal(targets.querySelectorAll('[data-entry]').length, pageSize)
  assert.deepEqual(requests, ['targets:0'])
  for (let start = pageSize; start < total; start += pageSize) {
    await click(targets, 'Load more targets')
    assert.equal(targets.querySelectorAll('[data-entry]').length, start + pageSize)
    assert.equal(document.activeElement?.getAttribute('data-entry'), `/targets/${start + 1}/`, 'focus enters the appended page')
  }
  assert.equal(requests.length, total / pageSize, 'one list request per page and no per-target reads')
  assert(![...targets.querySelectorAll('button')].some((b) => b.textContent === 'Load more targets'))
  let targetHeight = 600
  Object.defineProperty(targets, 'clientHeight', { get: () => targetHeight })
  targets.scrollTop = 35000
  await act(async () => targets.dispatchEvent(new Event('scroll', { bubbles: true })))
  targets.scrollTop = 38000 // the last scroll event may still be queued when a pane is hidden
  await click(targets, 'archive-1000.example')
  targetHeight = 0
  const folders = pane('Folders and documents')
  assert.equal(document.activeElement, folders)
  await click(folders, 'Overviewoverview.md')
  const reader = pane('Document reader')
  assert.equal(document.activeElement, reader)
  assert.match(reader.textContent ?? '', /Library overview/)
  await click(reader, 'Files')
  assert.equal(document.activeElement?.getAttribute('data-entry'), file.path, 'return to the file row')
  targets.scrollTop = 0 // simulate a hidden mobile pane losing its physical scroll offset
  await click(folders, 'Targets')
  assert.equal(targets.scrollTop, 38000, 'restore target-list scroll after returning')
  assert.equal(document.activeElement?.getAttribute('data-entry'), '/targets/1000/', 'return to the selected target row')
  assert.deepEqual(requests.slice(total / pageSize), ['selected-folder', 'selected-document'])

  pagedRead = true
  await act(async () => mount({ target: 1000, folder: targetPath, file: 11, line: 9 }))
  await flush()
  assert.match(reader.textContent ?? '', /Later search match/)
  await click(reader, 'Read from start')
  assert.match(reader.textContent ?? '', /C:\\notes\\today \*literal\*/)
  assert.doesNotMatch(reader.textContent ?? '', /Later search match/)
  assert.equal(reader.querySelectorAll('a').length, 0, 'Intel Markdown has no navigable anchor')
  await click(reader, 'Continue reading')
  assert.match(reader.textContent ?? '', /Library overview/, 'ordinary continuation failures preserve earlier text')
  continuationStatus = 403
  await click(reader, 'Continue reading')
  assert.doesNotMatch(reader.textContent ?? '', /Library overview|Copy link/, 'a denied continuation hides cached text and actions')

  pagedRead = false
  await click(reader, 'Retry')
  assert.match(reader.textContent ?? '', /Library overview/)
  refreshDenied = true
  await act(async () => { await query.invalidateQueries({ queryKey: ['intel'] }) })
  await flush()
  assert.match(reader.textContent ?? '', /This document is unavailable/)
  assert.doesNotMatch(reader.textContent ?? '', /Library overview|Copy link/)
  assert.equal(pane('Folders and documents').querySelectorAll('[data-entry]').length, 0, 'failed refresh hides cached folder entries')
  assert.equal(targets.querySelectorAll('[data-entry]').length, 0, 'failed refresh hides cached targets')
} finally {
  await act(async () => root.unmount())
  host.remove()
  query.clear()
  globalThis.fetch = originalFetch
}
console.log('Intel library: 1,000 targets, selected-only reads, scroll/focus, line links, inert Markdown and denied refreshes passed.')
process.exit(0)
