import assert from 'node:assert/strict'
import { ApiError } from '../src/lib/api'
import { intelApi, intelDiff, intelFilePath, readIntelBody } from '../src/lib/intel'
import { build, parse } from '../src/lib/route'
import { touches } from '../src/lib/useLive'

const originalFetch = globalThis.fetch
try {
  globalThis.fetch = async (input, init) => {
    const url = new URL(String(input), 'https://oddjob.example')
    assert.equal(url.pathname, '/api/intel/42/changes')
    assert.equal(url.searchParams.get('project'), 'ACME')
    assert.deepEqual(JSON.parse(String(init?.body)), { changes: [{
      op: 'put', path: '/targets/42/intel/inventory.json', expected: '301:7', body: '{"status":"下書き"}',
    }] })
    return Response.json({ detail: { current_version: '301:8' } }, { status: 409 })
  }
  await assert.rejects(intelApi.change(42, 'ACME', {
    op: 'put', path: '/targets/42/intel/inventory.json', expected: '301:7', body: '{"status":"下書き"}',
  }), (err) => err instanceof ApiError && err.status === 409 && err.message.includes('301:8'))
} finally {
  globalThis.fetch = originalFetch
}

const path = '/targets/42/intel/brief.md'
const body = 'Summary 😀\n\nNext paragraph\n'
const head = { path, file_id: 301, target_id: 42, version: '301:7', bytes: Buffer.byteLength(body) }
try {
  let calls = 0
  globalThis.fetch = async (input) => {
    const query = new URL(String(input), 'https://oddjob.example').searchParams
    assert.equal(query.get('file_id'), '301')
    assert.equal(query.get('project'), 'ACME')
    if (++calls === 1) return Response.json({ ...head, lines: [[1, 'Summary ']], more: true, next_line: 1, next_char_offset: 8 })
    assert.equal(query.get('start_line'), '1')
    assert.equal(query.get('char_offset'), '8')
    return Response.json({ ...head, lines: [[1, '😀'], [2, ''], [3, 'Next paragraph']], more: false })
  }
  assert.equal((await readIntelBody({ file_id: 301 }, 'ACME')).body, body, 'editing retains continuation bytes and trailing LF')
  globalThis.fetch = async () => Response.json(calls++ === 2
    ? { ...head, lines: [[1, 'start ']], more: true, next_line: 1, next_char_offset: 6 }
    : { ...head, version: '301:8', lines: [[1, 'finish']], more: false })
  await assert.rejects(readIntelBody({ file_id: 301 }, 'ACME'), (err) => err instanceof ApiError && err.status === 409,
    'an editor never receives a body assembled from two versions')

  globalThis.fetch = async (input, init) => {
    const url = new URL(String(input), 'https://oddjob.example')
    assert.equal(url.pathname, '/api/intel/grep')
    assert.equal(url.searchParams.has('project'), false, 'all-visible search omits project')
    assert.deepEqual(JSON.parse(String(init?.body)), { pattern: 'literal + punctuation', mode: 'fixed', cursor: 'stamp+with&punctuation' })
    return Response.json({ items: [], more: false, next_cursor: null })
  }
  await intelApi.grep({ pattern: 'literal + punctuation', mode: 'fixed' }, undefined, 'stamp+with&punctuation')
} finally {
  globalThis.fetch = originalFetch
}

const deepLink = '/projects/ACME/intel/repo%2Fwidget?intelTarget=42&intelFile=301&intelLine=17'
const [pathname, search] = deepLink.split('?')
assert.equal(build(parse(pathname, search)), deepLink, 'result navigation retains encoded host, stable file ID and matching line')
assert.equal(parse('/intel', search).intelFile, undefined, 'a file link is anchored to a scoped target')
const libraryLink = '/intel?browseTarget=42&browseFile=301&browseLine=17'
const [libraryPath, libraryQuery] = libraryLink.split('?')
assert.deepEqual(parse(libraryPath, libraryQuery), { view: 'intel', project: null, intelBrowse: { target: 42, file: 301, line: 17 } })
assert.equal(build(parse(libraryPath, libraryQuery)), libraryLink, 'the library reopens the same document at the same line')
assert.equal(parse('/targets', libraryQuery).intelBrowse, undefined, 'standalone selection is only used in the Intel library')
assert.equal(intelFilePath('/targets/42/intel/', 'nested/brief.md'), '/targets/42/intel/nested/brief.md')
assert.equal(intelFilePath('/targets/42/intel/', 'config/Containerfile'), '/targets/42/intel/config/Containerfile')
assert.equal(intelFilePath('/targets/42/intel/', 'nested/AGENTS.md'), '/targets/42/intel/nested/AGENTS.md')
assert.equal(intelFilePath('/targets/42/intel/', 'README.md'), '/targets/42/intel/README.md')
assert.equal(intelFilePath('/targets/42/intel/', 'a'.repeat(512)), '/targets/42/intel/' + 'a'.repeat(512))
for (const invalid of ['', '/absolute', 'nested/', 'nested//empty', 'nested/../brief.md', 'nested/./brief',
  'nested/.trash/file', 'nested\\file', 'nul\0name', 'line\nfeed', 'invalid\uD800', 'hidden/.env',
  'nested/cafe\u0301.json', '台帳.csv', 'has space', 'leading-space ', 'AGENTS.md', 'AGENTS.md/topic', 'a'.repeat(513)]) {
  assert.equal(intelFilePath('/targets/42/intel/', invalid), undefined, 'rejects ' + JSON.stringify(invalid))
}
assert.deepEqual(intelDiff('# Brief\nOld\n', '# Brief\nNew\n'), { start: 2, removed: ['Old'], added: ['New'] })
assert(touches(['intel', 'backlinks'], ['intel']))
assert(!touches(['vulns'], ['intel']))
console.log('Target Intel HTTP, exact body, routing, diff and invalidation checks passed.')
