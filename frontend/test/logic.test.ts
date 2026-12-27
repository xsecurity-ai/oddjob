/**
 * Pure client-side logic, exercised without a browser or a DOM.
 *
 *     npm run test:logic
 *
 * Only the parts where being wrong is silent: pruning table state that
 * refers to columns which no longer exist (symptom: an empty grid and a
 * user who concludes the import failed), and the dropdown ordering rule
 * (symptom: severity listed critical, high, info, low, medium, which
 * reads as a ranking and is the wrong one).
 */
import { highlight } from '../src/lib/highlight'
import { pageStart, pullOrigin } from '../src/lib/repositories'
import { estimateText, gaps } from '../src/lib/sourceChecks'
import { moveColumn, orderColumns } from '../src/lib/columnOrder'
import {
  explainSplit, largestRemainder, markerFor, markerRange, markers, moveMarker, setShare,
  withClouds,
} from '../src/lib/cloudSplit'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { elapsed, elapsedLong } from '../src/components/GhostTasksTable'
import { terminalBadge, endedBanner } from '../src/lib/terminalHeader'
import { terminalResizeGrid } from '../src/lib/terminalInput'
import { cancelQuestion } from '../src/components/CancelTaskDialog'
import { enumerateGate } from '../src/components/EnumerateMenu'
import { NMAP_DEFAULTS, UDP_TOP_PORTS, nmapPlan } from '../src/components/ghostTasking'
import { prune, describe as describeState, visibilityDiff } from '../src/lib/useTableState'
import {
  describeItem, filterableColumns, isArmed, nextSort, operatorsFor, valueForOperator,
  type ColumnDef, type FilterModel,
} from '../src/lib/columns'
import { filterRows, sortRows } from '../src/lib/tableOps'
import { byWorstFirst, collapse } from '../src/components/VulnRollupPanel'
import { maybeSorted, sortedStrings, isRanked } from '../src/lib/sortOptions'
import { THEMES } from '../src/palettes'
import { readChoice } from '../src/lib/useStoredChoice'
import { coalesceDelay, touches } from '../src/lib/useLive'
import { parse as parseRoute, build as buildRoute, isAlias, wireFilterOk,
         SCOPED_VIEWS, GLOBAL_VIEWS, switchView, switchProject, settleNext } from '../src/lib/route'
import { needsChange, shiftedCounts, triageAction, triageKey, verdictOf } from '../src/lib/triage'
import { filtersFromWire } from '../src/lib/useServerTable'
import { classifyScopeEntry, entryLabel } from '../src/lib/scopeEntry'
import { normaliseCode } from '../src/components/CountryPicker'
import { countFits, countHelper, regionChoice } from '../src/lib/cloudRegions'
import { makeScopePills, scopePills } from '../src/components/scopePills'
import { cap, windowSlice } from '../src/lib/pillLayout'
import { countryCell, extraAddresses, splitVersion } from '../src/lib/cellFacts'
import * as waf from '../src/lib/waf'
import * as rec from '../src/lib/recorder'
import { accountsAllowInvalidTls } from '../src/lib/api'
import { ApiError } from '../src/lib/api'
import { OptimisticStore, failureReason } from '../src/lib/optimistic'

import { parseDomains } from '../src/lib/domainInput'
import scopeCases from './scope-cases.json'
import domainCases from './domain-cases.json'
import { LIKELY_PORTS, parsePorts } from '../src/components/PortPicker'
import { POC_COLOR, POC_LABEL, POC_RANK, POC_STATES } from '../src/lib/lifecycle'
import { claimTime, decodeJwt, looksLikeJwt } from '../src/lib/jwt'
import { clean, dropEcho, render } from '../src/lib/terminal'
import { decodeB64 } from '../src/lib/b64'
import { altHostnames, asnLabel, expiryNote, humanBytes, packetFacts,
         parsePageNotes, resolvedAddresses } from '../src/lib/evidence'
import { drawBody, renderable, split } from '../src/lib/httpPacket'
import { anyUnseen, key, readingSession, reset as resetUnseen,
         sessionSpoke, snapshot } from '../src/lib/c2unseen'
import { softwareApi } from '../src/lib/software'

let pass = 0, fail = 0
const check = (label: string, cond: boolean, extra = '') => {
  if (cond) { pass++; console.log(`  PASS  ${label} ${extra}`) }
  else { fail++; console.log(`  FAIL  ${label} ${extra}`) }
}
const eq = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)

console.log('== PTY window sizes ==')
check('a terminal gives its actual current cell size',
  terminalResizeGrid(132, 55) === '132x55')
check('an invalid terminal size is refused rather than sent to the PTY', (() => {
  try { terminalResizeGrid(0, 40); return false } catch { return true }
})())

console.log('== pruning stale table state ==')
const fields = new Set(['host', 'severity', 'port'])
const stale = {
  sort: [{ field: 'host', sort: 'asc' as const },
         { field: 'removed_column', sort: 'desc' as const }],
  filter: { items: [{ field: 'severity', operator: 'is', value: 'high', id: 1 },
                    { field: 'gone', operator: 'is', value: 'x', id: 2 }] },
  columns: { host: true, gone: false },
  pagination: { page: 2, pageSize: 100 },
}
const p = prune(stale as never, fields)
check('sort on a removed column is dropped',
      eq(p.sort, [{ field: 'host', sort: 'asc' }]), JSON.stringify(p.sort))
check('filter on a removed column is dropped — this is the one that would '
      + 'otherwise empty the grid',
      (p.filter?.items ?? []).length === 1, JSON.stringify(p.filter?.items))
check('the surviving filter is kept intact',
      p.filter?.items?.[0]?.value === 'high')
check('visibility for a removed column is dropped',
      eq(Object.keys(p.columns ?? {}), ['host']), JSON.stringify(p.columns))
check('pagination survives untouched', eq(p.pagination, { page: 2, pageSize: 100 }))
check('empty stored state prunes to empty, not a crash',
      eq(prune({}, fields), {}))

console.log('\n== AWS regions: the Elastic IP cap ==')
{
  const ok = regionChoice({ region: 'eu-west-1', in_use: 2, quota: 5,
    quota_source: 'default', free: 3, note: null })
  check('a region with free IPs is selectable and says how many',
    ok.available && ok.free === 3 && ok.label === '3 free Elastic IPs' && ok.reason === null)
  const full = regionChoice({ region: 'us-west-2', in_use: 5, quota: 5,
    quota_source: 'applied', free: 0, note: null })
  check('a full region is shown but not selectable, with why',
    !full.available && full.label === '0 free Elastic IPs'
    && (full.reason ?? '').includes('5 of 5 in use'))
  const err = regionChoice({ region: 'ap-south-1', error: 'no answer within 10s' })
  check('a region that errored is unavailable and carries the error',
    !err.available && err.free === null && err.reason === 'no answer within 10s')
  const assumed = regionChoice({ region: 'us-east-2', in_use: 1, quota: 5,
    quota_source: 'assumed', free: 4, note: 'quota not readable' })
  check('an assumed quota still caps, and says it is assumed',
    assumed.available && assumed.free === 4 && assumed.label.includes('assumed'))
  check('count within free fits', countFits(3, 3) && countFits(1, 1))
  check('count past free does not', !countFits(4, 3) && !countFits(1, 0))
  check('unknown room fits nothing', !countFits(1, null))
  check('fractions and out-of-range counts do not fit',
    !countFits(1.5, 10) && !countFits(0, 10) && !countFits(51, 100))
  check('helper text names the room and the region',
    countHelper('eu-west-1', ok, false) === '3 Elastic IPs available in eu-west-1'
    && countHelper('us-east-2', assumed, false).endsWith('(quota assumed)')
    && countHelper('x-y-1', undefined, true).startsWith('Reading'))
}

console.log('\n== what counts as worth warning about ==')
const noFilter = { items: [] }
check('a default view is not dirty',
      describeState([], noFilter, {}, []).dirty === false)
check('a remembered sort is dirty but does NOT hide rows',
      describeState([{ field: 'host', sort: 'asc' }], noFilter, {}, []).hiding === false)
const filtered = { items: [{ field: 'severity', operator: 'is', value: 'critical', id: 1 }] }
check('an active filter hides rows',
      describeState([], filtered as never, {}, []).hiding === true)
check('a filter with no value yet does not count',
      describeState([], { items: [{ field: 'x', operator: 'is', id: 1 }] } as never,
                    {}, []).hiding === false)
check('a quick search counts as hiding',
      describeState([], { items: [], quickFilterValues: ['acme'] } as never,
                    {}, []).hiding === true)
check('an empty quick search does not',
      describeState([], { items: [], quickFilterValues: [''] } as never,
                    {}, []).hiding === false)
check('the summary names what is on',
      describeState([], { items: [], quickFilterValues: ['acme'] } as never,
                    { port: false }, []).summary === 'search “acme” · 1 column hidden',
      describeState([], { items: [], quickFilterValues: ['acme'] } as never,
                    { port: false }, []).summary)
check('matching the default sort is not dirty',
      describeState([{ field: 'host', sort: 'asc' }], noFilter, {},
                    [{ field: 'host', sort: 'asc' }]).dirty === false)

console.log('\n== column visibility: view defaults vs user choice ==')
check('hiding what the view already hides stores nothing',
      eq(visibilityDiff({ project_code: false }, { project_code: false }), {}))
check('a user re-showing a view-hidden column IS stored',
      eq(visibilityDiff({ project_code: true }, { project_code: false }),
         { project_code: true }))
check('a user hiding a normally-visible column is stored',
      eq(visibilityDiff({ port: false }, {}), { port: false }))
check('untouched visible columns are not stored',
      eq(visibilityDiff({ host: true, port: true }, {}), {}))

console.log('\n== several conditions at once ==')
// The point of moving off @mui/x-data-grid: its free tier hardcodes
// disableMultipleColumnsFiltering, so the second condition replaced the
// first. These are the cases where being wrong is silent — a condition
// that quietly matches everything looks exactly like one that works.
const webCols: ColumnDef[] = [
  { field: 'url', headerName: 'URL' },
  { field: 'status_code', headerName: 'Status', type: 'number' },
  { field: 'crawled', headerName: 'Fetched', type: 'boolean' },
  { field: 'title', headerName: 'Title', valueGetter: (v) => v ?? '' },
  { field: 'secret', headerName: 'Secret', filterable: false },
]
const web = [
  { url: 'https://a.acme.example/admin', status_code: 500, crawled: true, title: null, secret: 'hunter2' },
  { url: 'https://a.acme.example/login', status_code: 200, crawled: true, title: 'Login', secret: 'hunter2' },
  { url: 'https://b.corp.example/admin', status_code: 503, crawled: false, title: null, secret: 'hunter2' },
  { url: 'https://b.corp.example/health', status_code: 404, crawled: false, title: 'Health', secret: 'hunter2' },
]
const and: FilterModel = {
  items: [{ field: 'status_code', operator: '>=', value: '500' },
          { field: 'url', operator: 'contains', value: 'admin' }],
  logicOperator: 'and',
}
check('two conditions ANDed keep only the rows matching both',
      eq(filterRows(web, and, webCols).map((r) => r.status_code), [500, 503]),
      JSON.stringify(filterRows(web, and, webCols).map((r) => r.url)))
// Deliberately two conditions that match DIFFERENT rows, so AND and OR
// cannot give the same answer and the assertion means something.
const or: FilterModel = {
  items: [{ field: 'status_code', operator: '>=', value: '500' },
          { field: 'url', operator: 'contains', value: 'health' }],
  logicOperator: 'or',
}
check('ORed, a row matching either is kept',
      eq(filterRows(web, or, webCols).map((r) => r.status_code), [500, 503, 404]),
      JSON.stringify(filterRows(web, or, webCols).map((r) => r.status_code)))
check('and ANDed, the same pair matches nothing',
      filterRows(web, { ...or, logicOperator: 'and' }, webCols).length === 0)
check('no logicOperator means AND, not "whatever is first"',
      filterRows(web, { items: and.items }, webCols).length === 2)
check('two conditions on the SAME column are a range, which is the thing '
      + 'a one-condition-per-column model cannot express',
      filterRows(web, { items: [
        { field: 'status_code', operator: '>=', value: '400' },
        { field: 'status_code', operator: '<', value: '500' }] }, webCols)
        .length === 1)
check('a half-typed condition filters nothing rather than everything',
      filterRows(web, { items: [{ field: 'url', operator: 'contains', value: '' }] },
                 webCols).length === 4)
check('an operator we do not recognise KEEPS the rows — never hide a '
      + 'finding because a filter was not understood',
      filterRows(web, { items: [{ field: 'url', operator: 'sorcery', value: 'x' }] },
                 webCols).length === 4)
check('isEmpty is armed with no value and really does hide rows',
      filterRows(web, { items: [{ field: 'title', operator: 'isEmpty' }] },
                 webCols).length === 2)
check('a condition and the search box both have to pass',
      filterRows(web, { items: [{ field: 'url', operator: 'contains', value: 'admin' }],
                        quickFilterValues: ['corp'] }, webCols).length === 1)

console.log('\n== the search box does not read a withheld column ==')
// Credentials marks its secret column `filterable: false` so that "a
// secret should not be discoverable by typing fragments of it into a
// filter box". Before this was honoured the panel left the column out
// and the search then read every column anyway.
check('a term matching only an unfilterable column matches no rows',
      filterRows(web, { items: [], quickFilterValues: ['hunter2'] }, webCols).length === 0)
check('while an ordinary column is still searched',
      filterRows(web, { items: [], quickFilterValues: ['health'] }, webCols).length === 1)
check('and the filter panel is offered the same set',
      eq(filterableColumns(webCols).map((c) => c.field),
         ['url', 'status_code', 'crawled', 'title']))

console.log('\n== what each column type may be asked ==')
const ops = (c: ColumnDef) => operatorsFor(c).map((o) => o.value)
check('a boolean gets is/not and presence, and nothing else — every '
      + 'other operator reaches filtering.py’s boolean branch and comes '
      + 'back as the NEGATION, with a 200',
      eq(ops({ field: 'b', type: 'boolean' }), ['is', 'not', 'isEmpty', 'isNotEmpty']),
      JSON.stringify(ops({ field: 'b', type: 'boolean' })))
check('a number gets no "contains"',
      !ops({ field: 'n', type: 'number' }).includes('contains'))
check('a string gets no ">="',
      !ops({ field: 's' }).includes('>='))
check('every operator offered is one filtering.py lists in _TEXT_OPS or '
      + '_NUM_OPS',
      [...new Set([...ops({ field: 's' }), ...ops({ field: 'n', type: 'number' }),
                   ...ops({ field: 'b', type: 'boolean' }),
                   ...ops({ field: 'v', type: 'singleSelect' })])]
        .every((o) => new Set([
          'contains', 'doesNotContain', 'equals', 'doesNotEqual', 'startsWith',
          'endsWith', 'isEmpty', 'isNotEmpty', 'isAnyOf', 'is', 'not',
          '=', '!=', '>', '>=', '<', '<=']).has(o)))

console.log('\n== pruning a condition whose operator has gone ==')
// The other half of "stale state must never hide data silently": a
// `contains` left on a column that is now a number is not recognised by
// matches(), so the chip says filtered and nothing is filtered.
const typed: ColumnDef[] = [{ field: 'port', type: 'number' }, { field: 'host' }]
const typedFields = new Set(['port', 'host'])
const stalely = prune({ filter: { items: [
  { field: 'port', operator: 'contains', value: '44' },
  { field: 'port', operator: '>=', value: '443' },
  { field: 'host', operator: 'contains', value: 'acme' },
] } }, typedFields, typed)
check('a condition the column can no longer answer is dropped',
      (stalely.filter?.items ?? []).length === 2,
      JSON.stringify(stalely.filter?.items))
check('without columns given, only the field is checked — which is what '
      + 'the storage layer could do before it knew about operators',
      (prune({ filter: { items: [{ field: 'port', operator: 'contains', value: '44' }] } },
             typedFields).filter?.items ?? []).length === 1)

console.log('\n== clicking a header ==')
check('a fresh column sorts ascending', eq(nextSort([], 'host'), [{ field: 'host', sort: 'asc' }]))
check('a ranking column puts the most first, then least, then clears',
      eq(nextSort([], 'work', false, 'desc'), [{ field: 'work', sort: 'desc' }])
      && eq(nextSort([{ field: 'work', sort: 'desc' }], 'work', false, 'desc'), [{ field: 'work', sort: 'asc' }])
      && eq(nextSort([{ field: 'work', sort: 'asc' }], 'work', false, 'desc'), []))
check('clicking again reverses',
      eq(nextSort([{ field: 'host', sort: 'asc' }], 'host'), [{ field: 'host', sort: 'desc' }]))
check('and a third click clears it, rather than cycling forever',
      eq(nextSort([{ field: 'host', sort: 'desc' }], 'host'), []))
check('a different column replaces the sort',
      eq(nextSort([{ field: 'host', sort: 'asc' }], 'port'), [{ field: 'port', sort: 'asc' }]))
check('shift-clicking adds to it instead',
      eq(nextSort([{ field: 'sev', sort: 'asc' }], 'host', true),
         [{ field: 'sev', sort: 'asc' }, { field: 'host', sort: 'asc' }]))
check('and shift-clicking it off leaves the rest in place',
      eq(nextSort([{ field: 'sev', sort: 'asc' }, { field: 'host', sort: 'desc' }],
                  'host', true),
         [{ field: 'sev', sort: 'asc' }]))

console.log('\n== a column may insist on its own order ==')
// Severity is a string, so the generic comparator sorts it critical,
// high, info, low, medium — putting "info" third on a findings table.
const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
const sevCols: ColumnDef[] = [{
  field: 'sev',
  sortComparator: (a, b) => (RANK[a as string] ?? 9) - (RANK[b as string] ?? 9),
}]
const sevRows = [{ sev: 'info' }, { sev: 'critical' }, { sev: 'medium' }]
check('sortComparator is honoured, so ascending really is worst first',
      eq(sortRows(sevRows, [{ field: 'sev', sort: 'asc' }], sevCols).map((r) => r.sev),
         ['critical', 'medium', 'info']),
      JSON.stringify(sortRows(sevRows, [{ field: 'sev', sort: 'asc' }], sevCols)
        .map((r) => r.sev)))
check('and without one the generic comparator would have got it wrong',
      eq(sortRows(sevRows, [{ field: 'sev', sort: 'asc' }], [{ field: 'sev' }])
        .map((r) => r.sev), ['critical', 'info', 'medium']))
check('a second sort key breaks ties in the first',
      eq(sortRows([{ a: 1, b: 'z' }, { a: 1, b: 'a' }, { a: 0, b: 'm' }],
                  [{ field: 'a', sort: 'asc' }, { field: 'b', sort: 'asc' }],
                  [{ field: 'a' }, { field: 'b' }]).map((r) => `${r.a}${r.b}`),
         ['0m', '1a', '1z']))

console.log('\n== saying what a condition does, in words ==')
check('an operator with a value reads as a sentence',
      describeItem({ field: 'status_code', operator: '>=', value: '500' },
                   { field: 'status_code', headerName: 'Status', type: 'number' })
        === 'Status ≥ 500')
check('one without a value does not pretend to have one',
      describeItem({ field: 'title', operator: 'isEmpty' },
                   { field: 'title', headerName: 'Title' }) === 'Title is empty')
check('a list is spelled out',
      describeItem({ field: 's', operator: 'isAnyOf', value: ['200', '401'] },
                   { field: 's', headerName: 'Status' }) === 'Status is any of 200, 401')
check('a condition with no column falls back to the field name',
      describeItem({ field: 'mystery', operator: 'contains', value: 'x' })
        === 'mystery contains x')

console.log('\n== armed, or still being typed ==')
check('no field is never armed', isArmed({ field: '', operator: 'contains', value: 'x' }) === false)
check('no value is not armed', isArmed({ field: 'a', operator: 'contains' }) === false)
check('an empty string is not armed',
      isArmed({ field: 'a', operator: 'contains', value: '' }) === false)
check('an empty list is not armed',
      isArmed({ field: 'a', operator: 'isAnyOf', value: [] }) === false)
check('isEmpty needs no value to be armed',
      isArmed({ field: 'a', operator: 'isEmpty' }) === true)
check('zero IS a value — the bug where "port = 0" filters nothing',
      isArmed({ field: 'a', operator: '=', value: 0 }) === true)
check('and so is false',
      isArmed({ field: 'a', operator: 'is', value: false }) === true)

console.log('\n== dropdown ordering ==')
check('arbitrary lists sort, numeric-aware',
      eq(sortedStrings(['web10', 'web2', 'api']), ['api', 'web2', 'web10']),
      JSON.stringify(sortedStrings(['web10', 'web2', 'api'])))
check('severity is recognised as ranked',
      isRanked(['critical', 'high', 'medium', 'low', 'info']))
check('and is therefore NOT alphabetised',
      eq(maybeSorted(['critical', 'high', 'medium', 'low', 'info']),
         ['critical', 'high', 'medium', 'low', 'info']))
check('smtp security keeps most-secure-first',
      eq(maybeSorted(['starttls', 'tls', 'none']), ['starttls', 'tls', 'none']))
check('a mixed list is not treated as ranked',
      isRanked(['critical', 'bananas']) === false)
check('a one-item list is not treated as ranked', isRanked(['critical']) === false)

console.log('\n== themes ==')
const SLOTS = ['bg', 'bgDeep', 'paper', 'raised', 'pink', 'cyan', 'yellow',
               'orange', 'green', 'red', 'purple', 'text', 'muted']
check('every theme fills every slot',
      THEMES.every((t) => SLOTS.every((k) => /^#[0-9a-fA-F]{6}$/.test(
        (t.palette as Record<string, string>)[k] ?? ''))),
      THEMES.filter((t) => !SLOTS.every((k) =>
        /^#[0-9a-fA-F]{6}$/.test((t.palette as Record<string, string>)[k] ?? '')))
        .map((t) => t.id).join(',') || 'all ok')
check('theme ids are unique',
      new Set(THEMES.map((t) => t.id)).size === THEMES.length)
check('at least 24 themes', THEMES.length >= 24, String(THEMES.length))
check('only Synthwave draws the grid decor',
      THEMES.filter((t) => t.decor === 'synthwave').map((t) => t.id).join() === 'synthwave84')
check('no light theme claims glow',
      THEMES.filter((t) => t.mode === 'light').every((t) => !t.glow))

console.log('\n== live terminal header ==')

// Green "connected" and the "keystrokes go straight through" caption
// mean a PTY is on the far end, not merely that the browser reached
// Oddjob. Only an open+connected session with a live socket is both.
{
  const b = terminalBadge('open', true, 'live')
  check('open + connected + live socket is the typable, green one',
        b.ok && b.canType && b.label === 'connected', JSON.stringify(b))
}
{
  // The bug: a pending session whose websocket is up. The header used
  // to show green "connected / keystrokes go straight through" beside a
  // body that said there was nothing to type at.
  const b = terminalBadge('pending', false, 'live')
  check('pending session is never green and never invites typing',
        !b.ok && !b.canType && b.label === 'waiting for the ghost…',
        JSON.stringify(b))
}
{
  const b = terminalBadge('closed', false, 'live')
  check('a closed session reads disconnected, not connected',
        !b.ok && !b.canType && b.label === 'disconnected', JSON.stringify(b))
}
{
  // Session is fine server-side; this browser's socket has not come up
  // (or dropped). Not typable yet, but the far side is not the problem.
  const b = terminalBadge('open', true, 'connecting')
  check('open session with a socket still connecting is not yet typable',
        !b.ok && !b.canType && b.label === 'connecting…', JSON.stringify(b))
}
{
  const b = terminalBadge('open', true, 'closed')
  check('open session with a dropped socket says reconnecting',
        !b.ok && !b.canType && b.label === 'reconnecting…', JSON.stringify(b))
}

console.log('\n== ended-session banner ==')
{
  // A session that produced output: the transcript IS the record.
  const b = endedBanner(7, null)
  check('a session with exchanges ended and points to the transcript',
        b.lead === 'This session has ended.'
        && b.sub === 'The transcript below is the record.', JSON.stringify(b))
}
{
  // The bug: 0 exchanges, closed because the ghost never opened it.
  // It must not claim a transcript that does not exist.
  const b = endedBanner(0, 'the ghost did not open this shell in time')
  check('a never-opened session says why, and that nothing was recorded',
        b.lead === 'The ghost did not open this shell in time.'
        && b.sub === 'Nothing was recorded.', JSON.stringify(b))
}
{
  const b = endedBanner(0, null)
  check('an empty session with no note still does not promise a record',
        b.lead === 'This terminal did not open.'
        && b.sub === 'Nothing was recorded.', JSON.stringify(b))
}
{
  // Idle means it DID open; with output, there is a transcript.
  const b = endedBanner(4, 'idle: no activity for 5 minutes')
  check('an idle close with output keeps the idle lead and the transcript',
        b.lead === 'This terminal closed after 5 minutes idle.'
        && b.sub === 'The transcript below is the record.', JSON.stringify(b))
}
{
  const b = endedBanner(0, 'idle: no activity for 5 minutes')
  check('an idle close with nothing typed records nothing',
        b.lead === 'This terminal closed after 5 minutes idle.'
        && b.sub === 'Nothing was recorded.', JSON.stringify(b))
}

console.log('\n== URL routing ==')

const r1 = parseRoute('/projects/ACME/targets/web01.corp.example/services/tcp/443')
check('the full path parses',
      r1.project === 'ACME' && r1.view === 'targets'
      && r1.host === 'web01.corp.example' && r1.protocol === 'tcp' && r1.port === 443,
      JSON.stringify(r1))
check('and rebuilds to itself',
      buildRoute(r1) === '/projects/ACME/targets/web01.corp.example/services/tcp/443',
      buildRoute(r1))
check('/ lands on the project list, not targets-across-everything',
      eq(parseRoute('/'), { view: 'projects', project: null }))
check('an empty path is the same as /',
      eq(parseRoute(''), { view: 'projects', project: null }))
check('/projects lists projects',
      parseRoute('/projects').view === 'projects')
check('but a project of its own still defaults to its targets',
      eq(parseRoute('/projects/ACME'), { view: 'targets', project: 'ACME' }))
check('an unknown view under a project falls back to its targets',
      parseRoute('/projects/ACME/nope').view === 'targets')
check('a project code is upper-cased',
      parseRoute('/projects/acme').project === 'ACME')
check('a global view needs no project',
      eq(parseRoute('/config'), { view: 'config', project: null }))
check('a scoped view without a project means all projects',
      eq(parseRoute('/vulns'), { view: 'vulns', project: null }))
check('an unknown view falls back rather than erroring',
      parseRoute('/projects/ACME/nonsense').view === 'targets')
check('a typo at the root falls back to the project list',
      parseRoute('/wat').view === 'projects')
check('a hostname with dots survives',
      parseRoute('/projects/X/targets/a.b.c.d').host === 'a.b.c.d')
check('a percent-encoded host is decoded',
      parseRoute('/projects/X/targets/a%2Eb.example').host === 'a.b.example',
      parseRoute('/projects/X/targets/a%2Eb.example').host)
check('a non-numeric port is ignored rather than becoming NaN',
      parseRoute('/projects/X/targets/h/services/tcp/abc').port === undefined)
check('switching view drops the host from the path',
      buildRoute({ view: 'vulns', project: 'ACME' }) === '/projects/ACME/vulns')
check('no project builds a bare view path',
      buildRoute({ view: 'targets', project: null }) === '/targets')

// The exchange modals ride in the query string, like `finding` does. A
// link naming one must round-trip: parse it back to the same number, and
// build it back into the bar. `parse` takes pathname and search as two
// arguments — the way App calls it with window.location — so the tests
// do the same rather than smuggling the query into the path.
const wp = parseRoute('/projects/ACME/web', '?tab=urls&packet=42')
check('a packet id parses from the query string',
      wp.packet === 42 && wp.tab === 'urls' && wp.view === 'web',
      JSON.stringify(wp))
check('and rebuilds to itself',
      buildRoute(wp) === '/projects/ACME/web?tab=urls&packet=42',
      buildRoute(wp))
const wr = parseRoute('/projects/ACME/web', '?replay=7')
check('a replay id parses from the query string', wr.replay === 7, JSON.stringify(wr))
check('and rebuilds to itself', buildRoute(wr) === '/projects/ACME/web?replay=7',
      buildRoute(wr))
// A hand-edited or stale value that is not a positive integer means
// nothing is open — the same guard `finding` gets, not an empty dialog.
check('an empty packet id opens nothing',
      parseRoute('/projects/ACME/web', '?packet=').packet === undefined)
check('a non-numeric packet id opens nothing',
      parseRoute('/projects/ACME/web', '?packet=nonsense').packet === undefined)
check('both can be named at once without one eating the other',
      buildRoute({ view: 'web', project: 'ACME', packet: 1, replay: 2 })
      === '/projects/ACME/web?packet=1&replay=2')

// #542: every window the Vulns view opens is in the URL, beside the
// tab and the filters, so a link reopens the same reading.
{
  const v = parseRoute('/projects/ACME/vulns',
    '?tab=secrets-by-type&secret=31&filter=' + encodeURIComponent(
      JSON.stringify([{ field: 'triage', op: 'doesNotEqual', value: 'false_positive' }])))
  check('a secret-source id parses from the query string',
        v.secret === 31 && v.tab === 'secrets-by-type', JSON.stringify(v))
  check('and the filter rides along', !!v.filter && v.logic === undefined,
        String(v.filter))
  const again = parseRoute('/projects/ACME/vulns', buildRoute(v).split('?')[1])
  check('the whole reading round-trips through build',
        again.secret === 31 && again.filter === v.filter
        && again.tab === 'secrets-by-type', buildRoute(v))
  check('a proof id parses and rebuilds',
        buildRoute(parseRoute('/projects/ACME/vulns', '?poc=9'))
        === '/projects/ACME/vulns?poc=9')
  check('a non-numeric secret id opens nothing',
        parseRoute('/projects/ACME/vulns', '?secret=x').secret === undefined)
  check('OR logic is kept only beside a filter',
        parseRoute('/projects/ACME/vulns', '?logic=or').logic === undefined
        && parseRoute('/projects/ACME/vulns',
             '?logic=or&filter=' + encodeURIComponent('[{"field":"host","op":"contains","value":"a"}]')
           ).logic === 'or')
  check('a mangled filter is dropped rather than sent to be refused',
        parseRoute('/projects/ACME/vulns', '?filter=%7Bnope').filter === undefined
        && !wireFilterOk('{"field":"x"}') && !wireFilterOk('[]')
        && wireFilterOk('[{"field":"host","op":"contains","value":"a"}]'))
  check('closing drops the key rather than leaving it empty',
        !buildRoute({ ...v, secret: undefined }).includes('secret='),
        buildRoute({ ...v, secret: undefined }))
  const m = filtersFromWire('[{"field":"severity","op":"is","value":"high"}]', 'or')
  check('the bar\'s filters become the panel\'s model',
        m?.items[0].field === 'severity' && m?.items[0].operator === 'is'
        && m?.items[0].value === 'high' && m?.logicOperator === 'or',
        JSON.stringify(m))
  check('and no filter in the bar is no model, not an empty one',
        filtersFromWire(null) === null && filtersFromWire('nope') === null)
}
// The sign-in detour (#542). `next=/ACME/vulns/10866` -- the project
// code with no `projects/` in front -- landed on the project list of
// whatever engagement was remembered, because nothing recognised it.
{
  const a = parseRoute('/ACME/vulns/10866')
  check('a /CODE/view alias names that project and view',
        a.project === 'ACME' && a.view === 'vulns', JSON.stringify(a))
  check('and a number under vulns is the finding, not a host',
        a.finding === 10866 && a.host === undefined, JSON.stringify(a))
  check('the canonical path reads the same way',
        parseRoute('/projects/ACME/vulns/10866').finding === 10866)
  check('and builds to the canonical form',
        buildRoute(a) === '/projects/ACME/vulns?finding=10866', buildRoute(a))
  check('a query finding wins over a path one',
        parseRoute('/projects/ACME/vulns/1', '?finding=2').finding === 2)
  check('a hostname under another view is still a host',
        parseRoute('/ACME/targets/web01.acme.example').host === 'web01.acme.example'
        && parseRoute('/projects/ACME/targets/1234').host === '1234')
  check('the alias forms are recognised as aliases',
        isAlias('/ACME/vulns/10866') && isAlias('/projects/ACME/vulns/10866')
        && isAlias('/acme/targets'))
  check('and the canonical forms are not',
        !isAlias('/projects/ACME/vulns') && !isAlias('/vulns') && !isAlias('/')
        && !isAlias('/projects/ACME/targets/web01.acme.example')
        && !isAlias('/wat'))
  check('a global view is never read as a project code',
        parseRoute('/config/vulns').view === 'config')
  // consumeNext builds over the DESTINATION's query: the bar there is
  // `?next=...`, and building over it kept `next` for the session.
  const dest = parseRoute('/projects/ACME/vulns', '?tab=secrets&finding=7')
  const built = buildRoute(dest, '?tab=secrets&finding=7')
  check('the destination keeps its own keys and gains no `next`',
        built.includes('tab=secrets') && built.includes('finding=7')
        && !built.includes('next'), built)
}
// Inline triage on groups (#542).
check('one verdict across a group is that verdict',
      verdictOf(['true_positive', 'true_positive']) === 'true_positive')
check('members that disagree are mixed, not the first one\'s',
      verdictOf(['true_positive', 'false_positive']) === 'mixed')
check('blank verdicts read as the default',
      verdictOf([null, 'needs_investigating', '']) === 'needs_investigating'
      && verdictOf([]) === 'needs_investigating')
check('a group button changes only what is not already that verdict',
      eq(needsChange([{ id: 1, triage: 'true_positive' },
                      { id: 2, triage: 'false_positive' },
                      { id: 3, triage: null }], 'true_positive'), [2, 3]))
check('and clearing reaches only what carries a verdict',
      eq(needsChange([{ id: 1, triage: 'true_positive' },
                      { id: 3, triage: null }], 'needs_investigating'), [1]))

// `?orders=` is a bare flag: presence means open, any value counts.
check('a standing-orders flag parses from the query string',
      parseRoute('/projects/ACME/targets', '?orders=1').orders === true)
check('and rebuilds to itself',
      buildRoute({ view: 'targets', project: 'ACME', orders: true })
      === '/projects/ACME/targets?orders=1')
check('a hand-edited value still opens the dialog',
      parseRoute('/projects/ACME/targets', '?orders=whatever').orders === true)
check('absence means closed',
      parseRoute('/projects/ACME/targets').orders === undefined)

// `?section=` names which settings section is showing. A pasted link
// lands on the section it names; a stale value falls back in the view,
// not here — parse only rejects the empty string.
check('a section key parses from the query string',
      parseRoute('/projects/ACME/settings', '?section=scope').section === 'scope')
check('and rebuilds to itself',
      buildRoute({ view: 'settings', project: 'ACME', section: 'scope' })
      === '/projects/ACME/settings?section=scope')
// Site Config is a GLOBAL view, and build's global branch returned the
// bare path -- so `?section=` was dropped, replace() saw no change, and
// the Section dropdown on Site Config did nothing when clicked.
check('a section on a global view survives the build',
      buildRoute({ view: 'config', project: null, section: 'Email (SMTP)' })
      === '/config?section=Email+%28SMTP%29')
check('a global view with a project remembered still keeps its section',
      buildRoute({ view: 'config', project: 'ACME', section: 'Slack' })
      === '/config?section=Slack')
check('a tab on a scoped view under All projects survives the build',
      buildRoute({ view: 'vulns', project: null, tab: 'by-target' })
      === '/vulns?tab=by-target')
check('a global view round-trips its section through parse',
      parseRoute('/config', '?section=Slack').section === 'Slack')

// `?shell=<agent id>` carries an open Ghost terminal, so a link to one is
// shareable: it rides the query string with the same positive-integer
// guard `finding` and `packet` get, and round-trips both ways.
const gs = parseRoute('/projects/ACME/ghosts', '?shell=70')
check('a ghost terminal parses from the query string',
      gs.shell === 70 && gs.view === 'ghosts' && gs.project === 'ACME',
      JSON.stringify(gs))
check('and rebuilds to itself',
      buildRoute(gs) === '/projects/ACME/ghosts?shell=70', buildRoute(gs))
check('an empty shell id opens no terminal',
      parseRoute('/projects/ACME/ghosts', '?shell=').shell === undefined)
check('a non-numeric shell id opens no terminal',
      parseRoute('/projects/ACME/ghosts', '?shell=nonsense').shell === undefined)
check('an empty section name means none',
      parseRoute('/projects/ACME/settings', '?section=').section === undefined)

console.log('\n== country codes typed by a person ==')
// The picker is freeSolo, because a country MaxMind returns that is
// missing from the list must still be settable -- a picker that
// cannot express a country is a picker that forces the restriction
// off. So anything can be typed, and this is what stands between
// that and a 422 the operator has to decode.
check('a lowercase code is accepted and upper-cased',
      normaliseCode('gb') === 'GB')
check('surrounding space is not part of the code',
      normaliseCode('  jp ') === 'JP')
check('a three-letter code is rejected', normaliseCode('GBR') === null)
check('a country NAME is rejected', normaliseCode('England') === null)
check('one letter is rejected', normaliseCode('G') === null)
check('empty is rejected', normaliseCode('') === null)
// Digits matter: `US` and `U5` differ by one keystroke and the
// second would be stored as a code that matches nothing, silently
// narrowing the list rather than widening it.
check('a digit is not a letter', normaliseCode('U5') === null)

console.log('\n== every view survives a reload ==')
// The bug this exists for: `ghost-debug` shipped in App's view map and
// was never added to route.ts, so `parse` did not recognise it and
// fell through to the default. The page worked; reloading it landed
// you on Targets, and nothing errored to say why.
//
// The types now make the two lists one list -- App's view map is
// `Record<View, ReactNode>` and every nav key is a `View` -- so losing
// an entry is a compile error, in two places, rather than a silent
// redirect. That is what stops it recurring. What the type does NOT
// state is the behaviour below: that each view actually round-trips
// through a URL. Both are needed, and neither replaces the other.
for (const v of SCOPED_VIEWS) {
  const url = `/projects/ACME/${v}`
  check(`/${v} under a project survives a reload`,
        eq(parseRoute(url), { view: v, project: 'ACME' }), url)
  check('...and rebuilds to the same URL', buildRoute(parseRoute(url)) === url)
}
for (const v of GLOBAL_VIEWS) {
  check(`/${v} survives a reload`,
        eq(parseRoute(`/${v}`), { view: v, project: null }))
}
// A repository's file and line are in the URL, and only on that page.
{
  const url = '/projects/ACME/repositories?tab=files&expand=7&repoFile=src%2Fa+b.py&repoLine=12'
  const [path, search] = url.split('?')
  const r = parseRoute(path, `?${search}`)
  check('a repository file and line are read from the URL', r.repoFile === 'src/a b.py' && r.repoLine === 12)
  check('...and written back', eq(parseRoute(path, buildRoute(r, '').slice(path.length)), r))
  check('...but do not follow to another page', !buildRoute({ view: 'vulns', project: 'ACME' }, `?${search}`).includes('repo'))
}
{
  const kinds = (lines: string[], path: string) => highlight(lines, path).map((l) => l.map((t) => t.kind).join())
  check('a block comment carries over lines', eq(kinds(['a /* b', 'c */ if'], 'x.ts'), ['text,comment', 'comment,text,keyword']))
  check('/*/ does not close itself', eq(kinds(['/*/ x'], 'x.c'), ['comment']))
  check('a quote inside a comment is comment', eq(kinds(["# it's"], 'x.py'), ['comment']))
  check('an escaped quote does not end a string', eq(kinds(['"a\\"b" 1'], 'x.go'), ['string,text,number']))
  const src = ['<script>alert(1)</script> "', '\\', '`${x}`', '\u0000 é 漢']
  for (const path of ['a.js', 'a.html', 'a.sql', 'Dockerfile', 'a.unknown']) {
    check(`highlighting ${path} loses nothing`, eq(highlight(src, path).map((l) => l.map((t) => t.text).join('')), src))
  }
  const began = Date.now()
  highlight(Array(500).fill('"'.repeat(3999)), 'x.js')
  highlight(Array(500).fill('/*'.repeat(1999)), 'x.js')
  check('hostile lines are colored quickly', Date.now() - began < 3000)
}
check('a line is found on its page', eq([1, 2000, 2001, 0].map(pageStart), [1, 1, 2001, 1]))
{
  const ghosts = [{ id: 3, name: 'g1', address: '192.0.2.9' }]
  check('the provider sees the Ghost by default', pullOrigin('auto', ghosts, true).includes('192.0.2.9'))
  check('...else this server', pullOrigin('auto', [], true).includes('server'))
  check('...and says when neither can', pullOrigin('auto', [], false).includes('none is online'))
}
{
  const e = { checks: 2, checks_total: 170, files: 30, files_total: 900, conversations: 12, passes: 2, tokens: 400000, files_too_large: 3 }
  check('an estimate says checks, files, passes and tokens', ['2 of 170', '30 of 900', '12 conversations', '2 passes', '400,000'].every((x) => estimateText(e, 1e6).includes(x)))
  check('...and when the limit will cut it short', estimateText(e, 1000).includes('will not be read') && !estimateText(e, 1e6).includes('will not be read'))
  check('...and when there is nothing to do', estimateText({ conversations: 0 }, 1).includes('nothing new'))
  const c = { files_read: 20, files_planned: 30, files_unchanged: 0, files_total: 900, checks_finished: 1, checks_cut_short: ['a-b'], checks_failed: [], not_read_again: 1, not_seen: [] }
  check('a run says what it did not read', gaps(c, e).length === 4 && gaps(c, e)[0].startsWith('10 planned'))
  check('...and nothing when it read it all', gaps({ ...c, files_read: 30, checks_cut_short: [], not_read_again: 0 }, {}).length === 0)
}
check('a repository event refreshes the page and its findings',
      touches(['repository', 7], ['repositories']) && touches(['repositories', 'X'], ['repositories']) && touches(['vulns', 'X'], ['repositories']))
// A view that does not exist still falls back rather than erroring: a
// URL is something people edit by hand.
check('an unknown view under a project still falls back to targets',
      eq(parseRoute('/projects/ACME/nonesuch'),
         { view: 'targets', project: 'ACME' }))

console.log('\n== the ?next= round trip ==')
// `next` arrives in a URL anyone can craft. Validated on the client as
// well as the server, because checking in one place only is how a
// parameter like this becomes a phishing link.
const SAFE = (raw: string): boolean =>
  raw.startsWith('/') && !raw.startsWith('//')
  && !raw.includes('://') && !raw.includes('\\')

check('a normal path is accepted', SAFE('/projects/ACME/vulns'))
check('a protocol-relative URL is not', !SAFE('//evil.example'))
check('an absolute URL is not', !SAFE('https://evil.example/x'))
check('a backslash path is not', !SAFE('/\\evil.example'))
check('a bare path with a query is accepted', SAFE('/targets?q=web'))
check('the remembered path parses back to its route',
      eq(parseRoute('/projects/ACME/vulns'), { view: 'vulns', project: 'ACME' }))
check('and a deep one keeps its host and service',
      buildRoute(parseRoute('/projects/X/targets/h/services/tcp/22'))
      === '/projects/X/targets/h/services/tcp/22')

console.log('\n== scope classification agrees with the server ==')
// The gate that makes client-side classification safe at all.
//
// scope-cases.json is GENERATED from backend/app/scope.py: each entry is
// a line and the Entry that `classify()` produced for it. Both sides are
// held to it — this file checks the TypeScript port, and
// backend/tests/scopetest.py checks that `classify()` still answers the
// way the fixture records. Either implementation drifting turns one of
// the two gates red, which is the only thing standing between a pill
// that says `fqdn` and a server that files `cidr`.
//
// Regenerate (and read the diff — a change here is a change to what the
// scope lists mean) with:
//     cd backend && uv run python -c "..."   see the suite for the snippet
//
// Error TEXT is deliberately not compared. Matching prose across two
// languages buys nothing and breaks on every reword; what matters is
// that both sides agree a line parses, and agree on what it became.
const cases: Array<{ raw: string; subs?: boolean; ok: boolean; kind?: string
                     value?: string; included?: boolean
                     include_subdomains?: boolean }> = scopeCases
const disagree: string[] = []
for (const c of cases) {
  const r = classifyScopeEntry(c.raw, !!c.subs)
  const same = r.ok === c.ok && (!c.ok || (r.ok && r.kind === c.kind
                                 && r.value === c.value
                                 && r.included === c.included
                                 && r.includeSubdomains === c.include_subdomains))
  if (!same) {
    disagree.push(`${JSON.stringify(c.raw)} subs=${!!c.subs}: server ${
      c.ok ? `${c.kind} ${c.value} in=${c.included} sub=${c.include_subdomains}`
           : 'rejected'
    }, browser ${r.ok
      ? `${r.kind} ${r.value} in=${r.included} sub=${r.includeSubdomains}`
      : 'rejected'}`)
  }
}
check(`all ${cases.length} recorded server verdicts reproduced in the browser`,
      disagree.length === 0, disagree.slice(0, 3).join(' | '))
check('the fixture is not empty, which would make the check above vacuous',
      cases.length > 50, `${cases.length} cases`)
check('and it covers every kind the server can return',
      ['cidr', 'ipv4', 'ipv6', 'fqdn', 'wildcard']
        .every((k) => cases.some((c) => c.kind === k)))
check('and it covers lines the server rejects', cases.some((c) => !c.ok))
// The flag arrived after this gate did. A fixture that only ever called
// classify() one way would have kept passing while the port covered half
// of it, which is the exact failure the gate exists to prevent.
check('and it exercises the subdomains flag in both positions',
      cases.some((c) => c.subs) && cases.some((c) => !c.subs))
check('and pins that only an fqdn carries it',
      cases.some((c) => c.include_subdomains)
      && cases.filter((c) => c.include_subdomains)
              .every((c) => c.kind === 'fqdn'))

console.log('\n== an entry that covers a whole zone says so ==')
// entry_label exists on the server so a row covering a zone never prints
// as the bare apex in something the client reads. A pill is read while
// the operator is deciding whether the box is ticked right, so it is the
// last place that should show `acme.example` for a rule that is
// `acme.example (+subdomains)`.
check('the label matches the server for an fqdn with the flag',
      entryLabel('fqdn', 'acme.example', true) === 'acme.example (+subdomains)')
check('a wildcard already covers its zone, so it is unchanged',
      entryLabel('wildcard', '*.acme.example', true) === '*.acme.example')
check('and a range is unchanged', entryLabel('cidr', '203.0.113.0/24', true)
      === '203.0.113.0/24')

const subPills = makeScopePills(true)
check('the chip for a zone entry does not render as the bare name',
      subPills(['acme.example'])[0].label === 'acme.example (+subdomains)')
check('but the typed text is still what the pill carries, for searching '
      + 'and for deleting the right line',
      subPills(['acme.example'])[0].raw === 'acme.example')
check('a cidr under the same tick is not relabelled',
      subPills(['203.0.113.0/24'])[0].label === '203.0.113.0/24')
check('and is told the box did nothing to it, rather than left silent',
      (subPills(['203.0.113.0/24'])[0].note ?? '').includes('do not apply'))
check('a wildcard is told the same, in its own words',
      (subPills(['*.acme.example'])[0].note ?? '').includes('already covers'))
check('with the box clear, a name is just a name',
      scopePills(['acme.example'])[0].label === 'acme.example'
      && !scopePills(['acme.example'])[0].note)

console.log('\n== scope pills ==')
// One pill per line, in order: the index is what a delete button acts
// on, so a dropped or reordered pill deletes the wrong entry.
const pasted = ['203.0.113.0/24', '', 'portal.acme.example', 'not a host!!']
check('one pill per line is returned, blanks included',
      scopePills(pasted).length === pasted.length)
check('an unparseable line is marked as a problem',
      !!scopePills(pasted)[3].problem, scopePills(pasted)[3].problem)
check('a good line is not', !scopePills(pasted)[2].problem)
check('the pill keeps the text that was typed, not the stored form',
      scopePills(['PORTAL.Acme.Example'])[0].raw === 'PORTAL.Acme.Example')
check('and says so when the two differ',
      !!scopePills(['PORTAL.Acme.Example'])[0].note)

// Duplicates are keyed on what the server STORES, which is the whole
// point: these two lines are one entry to classify_many, and a pill list
// that called them two would have the operator hunting for a line the
// server never dropped.
const dupes = scopePills(['203.0.113.0/24', '203.0.113.5/24'])
check('two lines that mask to the same range are marked as duplicates',
      dupes[1].duplicate === true)
check('the first of them is not', !dupes[0].duplicate)
check('unrelated ranges are not',
      !scopePills(['203.0.113.0/24', '198.51.100.0/24'])[1].duplicate)
// Surprising, faithful: classify_many holds one `seen` set of values and
// does not key it on which list the line was for.
check('an exclusion of a line already included is a duplicate, as the '
      + 'server treats it',
      scopePills(['203.0.113.5', '!203.0.113.5'])[1].duplicate === true)
check('an exclusion says which list it lands on',
      (scopePills(['!203.0.113.5'])[0].kind ?? '').includes('out'))

console.log('\n== a pasted scope document ==')
// The size this input is actually for. Correctness at 400 lines, and a
// bound on how long deriving them may take, because the version of this
// component that re-derives on every keystroke is the one that drops
// input.
const doc: string[] = []
for (let i = 0; i < 400; i++) doc.push(`203.0.113.${i % 256}`)
for (let i = 0; i < 400; i++) doc.push(`host${i}.acme.example`)
for (let i = 0; i < 200; i++) doc.push(`10.${i}.0.0/16`)
for (let i = 0; i < 100; i++) doc.push(`*.site${i}.example`)
const big = scopePills(doc)
check('1,100 lines produce 1,100 pills', big.length === 1100)
check('none of the well-formed ones is called a problem',
      big.every((p) => !p.problem))
check('the 144 repeated addresses are marked as duplicates, not dropped',
      big.filter((p) => p.duplicate).length === 400 - 256,
      `${big.filter((p) => p.duplicate).length}`)
const t0 = Date.now()
for (let i = 0; i < 20; i++) scopePills(doc)
const per = (Date.now() - t0) / 20
check('deriving them stays well inside a frame', per < 16, `${per.toFixed(1)}ms`)

console.log('\n== how much of a 1,100-entry list reaches the DOM ==')
// The regression this component exists to avoid is a pill list that is
// lovely at five entries and unusable at four hundred, so the bound on
// rendered elements is asserted rather than assumed.
const many = scopePills(doc)
const capped = cap(many, 60)
check('the inline cloud is capped however long the list is',
      capped.length === 60, `${capped.length} of ${many.length}`)
check('and stays in document order',
      capped.every((x, n) => n === 0 || x.i > capped[n - 1].i))

// The entry worth seeing is the one that is wrong, and in a pasted
// document it is never in the first sixty lines.
const withBad = scopePills([...doc.slice(0, 300), '10.0.0.0/33',
                            ...doc.slice(300)])
const cappedBad = cap(withBad, 60)
check('a malformed line at 301 survives the cap, which a head-slice '
      + 'would have hidden',
      cappedBad.some(({ p }) => !!p.problem))
check('a short list is never reordered or trimmed',
      cap(scopePills(['203.0.113.1', 'bad!!', '203.0.113.2']), 60).length === 3)

check('the virtual window renders a few dozen rows, not 1,100', (() => {
  const w = windowSlice(1100, 0, 300, 30, 5)
  return w.last - w.first <= 30
})(), JSON.stringify(windowSlice(1100, 0, 300, 30, 5)))
check('scrolled to the middle it still renders a window, not a prefix',
      windowSlice(1100, 9000, 300, 30, 5).first === 295)
check('scrolled to the end it clamps to the last row',
      windowSlice(1100, 99999, 300, 30, 5).last === 1100)
check('an elastic overscroll past the end does not invert the slice', (() => {
  const w = windowSlice(1100, -400, 300, 30, 5)
  return w.first === 0 && w.last >= w.first
})())
check('an empty list windows to nothing rather than to NaN',
      JSON.stringify(windowSlice(0, 0, 300, 30, 5)) === '{"first":0,"last":0}')

console.log('\n== a host holds several addresses ==')
check('one address needs no chip', extraAddresses(['10.0.0.1']) === 0)
check('three addresses count the two the cell does not lead with',
      extraAddresses(['10.0.0.1', '10.0.0.2', '::1']) === 2)
// A host with no addresses must give 0. `length - 1` on an empty array
// is -1, which would render as a "+-1" chip.
check('no addresses is zero, not minus one', extraAddresses([]) === 0)
// A response cached from before the field existed. A cell that throws
// takes the whole table down with it.
check('an absent array does not throw', extraAddresses(undefined) === 0)
check('...nor a null one', extraAddresses(null) === 0)

console.log('== the Country cell keeps three kinds of blank apart ==')
// The point of the whole function. "No country shown" has three
// different causes and only one of them is a statement about the host;
// the other two are statements about us and about MaxMind. Collapsing
// them turns our own unfinished work into an assertion about the
// client's estate.
check('an address nobody looked up is OUR gap',
      countryCell({ kind: 'host', ip_addresses: ['192.0.2.4'], geo_pending: 1 })
        .state === 'unasked')
check('an address that WAS looked up and answered nothing is not that gap',
      countryCell({ kind: 'host', ip_addresses: ['192.0.2.34'], geo_pending: 0 })
        .state === 'unknown')
check('no addresses at all is neither',
      countryCell({ kind: 'host', ip_addresses: [] }).state === 'none')
check('a mobile app has nowhere to be',
      countryCell({ kind: 'mobile', ip_addresses: [] }).state === 'na')

const known = countryCell({ kind: 'host', ip_addresses: ['192.0.2.4'],
                            geo_country: 'JP', geo_country_name: 'Japan',
                            geo_countries: ['JP'], geo_pending: 0 })
check('a located address reports its country',
      known.state === 'known' && known.code === 'JP' && known.name === 'Japan')
// A host still carrying an unlooked-up second address is already
// located for the purposes of the cell: it has an answer to show, and
// the `+N` chip is what says there is more.
const cdn = countryCell({ kind: 'host', ip_addresses: ['192.0.2.4', '198.51.100.8'],
                          geo_country: 'JP', geo_countries: ['JP', 'SG'],
                          geo_pending: 1 })
check('a country already known wins over a pending sibling',
      cdn.state === 'known' && eq(cdn.state === 'known' ? cdn.all : [],
                                  ['JP', 'SG']))
// A client cached from before these fields existed has them undefined.
// A cell that throws takes the whole table with it.
// An ABSENT count must not read as a zero one. "We asked and found
// nothing" is the flattering reading of a thing we cannot determine,
// and the one that would quietly turn a stale cache into a result.
const old = countryCell({ kind: 'host', ip_addresses: ['192.0.2.4'] })
check('missing geo fields do not throw, and claim nothing rather than '
      + 'claiming we asked', old.state === 'unasked')
const solo = countryCell({ kind: 'host', ip_addresses: ['192.0.2.4'],
                           geo_country: 'US' })
check('a country with no list still lists itself',
      solo.state === 'known' && eq(solo.all, ['US']))

console.log('== RFC 1918 / APIPA addresses read as Internal ==')
// A host whose every address is private or link-local is not on the
// public internet. MaxMind will never give it a country, so "unknown"
// is misleading — the answer is "internal", full stop.
check('10.x is internal',
      countryCell({ kind: 'host', ip_addresses: ['10.1.2.3'] }).state === 'internal')
check('172.16-31 is internal',
      countryCell({ kind: 'host', ip_addresses: ['172.20.0.1'] }).state === 'internal')
check('192.168.x is internal',
      countryCell({ kind: 'host', ip_addresses: ['192.168.1.1'] }).state === 'internal')
check('169.254.x (APIPA) is internal',
      countryCell({ kind: 'host', ip_addresses: ['169.254.0.1'] }).state === 'internal')
check('a mix of private addresses is still internal',
      countryCell({ kind: 'host', ip_addresses: ['10.0.0.1', '192.168.1.1'] })
        .state === 'internal')
// A host with one public and one private address is NOT fully internal —
// it has a public presence, so the country lookup still applies.
check('one public address among privates is not internal',
      countryCell({ kind: 'host', ip_addresses: ['10.0.0.1', '192.0.2.4'] })
        .state !== 'internal')
// 172.15.x and 172.32.x are just outside the 172.16/12 range.
check('172.15.x is not internal',
      countryCell({ kind: 'host', ip_addresses: ['172.15.0.1'] })
        .state !== 'internal')
check('172.32.x is not internal',
      countryCell({ kind: 'host', ip_addresses: ['172.32.0.1'] })
        .state !== 'internal')
// A stale geo_country does not mask the internal answer: the IP range
// check runs before the geo lookup result.
const privWithGeo = countryCell({ kind: 'host', ip_addresses: ['192.168.0.1'],
                                  geo_country: 'US' })
check('a private address with a stale geo still reads internal',
      privWithGeo.state === 'internal')

console.log('== the Enumerate button opens for work that needs no agent ==')
// Locating addresses reads a database on this machine. Gating the
// whole menu on a connected ghost would hide it exactly when an
// operator with no fleet is most likely to want it.
check('no agents, but addresses to locate: the menu opens',
      enumerateGate(0, 0, true, 12).shut === false)
check('...and says why it is still worth opening',
      enumerateGate(0, 0, true, 12).tip.includes('sends nothing'))
check('no agents and nothing to locate: it stays shut',
      enumerateGate(0, 0, true, 0).shut === true)
check('no agents and geolocation unavailable: it stays shut',
      enumerateGate(0, 0, false, 12).shut === true)
// An enrolled-but-offline fleet is a different problem from an empty
// one, and the shut tooltip has to keep saying which.
check('a shut button still names the real agent problem',
      enumerateGate(0, 3, false, 0).tip.includes('offline'))
check('...and an empty fleet is named as empty',
      enumerateGate(0, 0, false, 0).tip.includes('nothing to run the scan'))
check('with an agent live it opens regardless of geolocation',
      enumerateGate(1, 1, false, 0).shut === false)
check('...and the tooltip goes back to the ordinary one',
      enumerateGate(1, 1, false, 0).tip === 'Find more of the estate')

console.log('\n== a ghost version says which build it is ==')
check('a release shows as itself', splitVersion('0.1.0').label === '0.1.0')
check('a release is not marked dev', splitVersion('0.1.0').dev === false)
const dv = splitVersion('0.1.0-dev-20261008T174500Z')
check('a dev build shows the triple', dv.label === '0.1.0')
check('a dev build is marked', dv.dev === true)
// "Has not reported" is a different statement from "is on an old one",
// and the cell renders them differently -- so neither may come back as
// an empty label that prints beside real versions.
check('null is not a version', splitVersion(null).label === null)
check('empty is not a version', splitVersion('').label === null)
check('whitespace is not a version either', splitVersion('   ').label === null)
// A value that is nothing but the suffix is malformed; showing an empty
// string for it would be worse than showing it whole.
check('a version that is only the suffix is left intact',
      splitVersion('-dev-20261008').label === '-dev-20261008')

console.log('\n== the enumerate box reads a paste the way the server will ==')
// domain-cases.json is GENERATED from `EnumerateRequest.wanted` in
// backend/app/routers/domains.py. The backend suite asserts the server
// still answers this; here the port has to agree with the same table.
// What travels to the server is the raw text, so every disagreement is
// the box telling the operator something untrue about what will happen.
{
  const drift: string[] = []
  for (const c of domainCases as { raw: string; wanted: string[] }[]) {
    const got = parseDomains(c.raw)
    if (JSON.stringify(got) !== JSON.stringify(c.wanted)) {
      drift.push(`${JSON.stringify(c.raw)}: port ${JSON.stringify(got)} vs server ${JSON.stringify(c.wanted)}`)
    }
  }
  check(`the port agrees with the server on all ${domainCases.length} cases`,
        drift.length === 0, drift.slice(0, 3).join(' | '))
}
// The specific disagreement this replaced, kept as its own line so a
// regression names itself rather than showing up as "case 7 differs".
check('a single-label name counts, because the server queues it',
      parseDomains('localhost').length === 1)
check('a wildcard run is eaten whole, not one star',
      parseDomains('**..acme.example')[0] === 'acme.example')
check('a port stays attached, because the server keeps it',
      parseDomains('acme.example:8443')[0] === 'acme.example:8443')
check('the first spelling of a duplicate wins',
      JSON.stringify(parseDomains('dup.example DUP.EXAMPLE')) === '["dup.example"]')

// ---------------------------------------------------------------------
// DataTable needs a parent that gives it a height
// ---------------------------------------------------------------------
//
// It sizes itself with `flex: 1; min-height: 0; overflow: hidden`,
// which only resolves inside a flex container that has a height. In a
// plain block `flex` is ignored, `overflow: hidden` then clips, and
// the grid inside asks for `height: 100%` of a parent that has none —
// a table cut off with no way to scroll to the rest of the rows. That
// is what GhostsView did.
//
// No type can express that contract, so it is checked against the
// source: a view either hands DataTable straight to the app shell
// (fragment root) or puts something with a height in between.
// Relative to the package root, not to this file. CI bundles this
// test into /tmp with esbuild before running it, so `import.meta.url`
// points at the bundle and resolved to `/src/views` — which exists
// nowhere. The npm script runs from `frontend/`, so cwd is stable.
const viewDir = join(process.cwd(), 'src', 'views')
for (const f of readdirSync(viewDir).filter((x) => x.endsWith('.tsx'))) {
  const src = readFileSync(join(viewDir, f), 'utf8')
  const at = src.indexOf('<DataTable')
  if (at < 0) continue
  const head = src.slice(src.lastIndexOf('return (', at), at)
  const fragmentRoot = /return \(\s*(\/\/[^\n]*\n\s*)*<>/.test(head)
  const directChild = /return \(\s*(\/\/[^\n]*\n\s*)*$/.test(head)
  // A real height, not `minHeight: 0`. That one is the OPPOSITE of
  // giving a height -- it is what lets a flex child shrink -- and an
  // earlier version of this check accepted it, which made the whole
  // assertion pass against the very bug it was written for.
  const givesHeight = /height:\s*'[^']*(vh|px|%)'|minHeight:\s*[1-9]/.test(head)
  check(`${f} gives DataTable a height to fill`,
        fragmentRoot || directChild || givesHeight)
}

// ---------------------------------------------------------------
// Queueing must not hold the modal open
// ---------------------------------------------------------------
// Pressing Queue used to `await` a request that creates thousands of
// rows with the dialog still up. On a large estate that is several
// seconds of a window that will not close and a button that does
// nothing — indistinguishable from a hang, and the natural response
// is to press Queue again.
//
// Checked structurally rather than by rendering: the property is
// "the submit path hands the work to `detach` and does not await it
// inline", and that is visible in the source. A render test would
// need a fake clock and five sets of fixtures to assert the same
// thing less directly.
const dlgDir = join(process.cwd(), 'src', 'components')
const QUEUEING = [
  'LookupQueueDialog.tsx', 'ScanRangesDialog.tsx', 'NmapScanDialog.tsx',
  'DetectDomainsDialog.tsx', 'WebDiscoveryDialog.tsx',
]
for (const f of QUEUEING) {
  const src = readFileSync(join(dlgDir, f), 'utf8')
  check(`${f} hands queueing to detach()`, /\bdetach\(/.test(src))
  // `const run = async` is the shape that awaited with the modal up.
  check(`${f} does not await its queue inline`,
        !/const (run|addScopeAndQueue) = async \(/.test(src))
  // A dialog that sets its own state after closing is writing to a
  // component that has unmounted; the report has to go to the parent.
  check(`${f} reports through onQueued, not its own state`,
        /onQueued/.test(src) && !/setDone\(/.test(src))
}

// ---------------------------------------------------------------
// How long a task has been running
// ---------------------------------------------------------------
// A task two minutes in and one wedged for three hours look
// identical without this, and the second is the one worth knowing
// about. Boundaries are where duration code goes wrong, so they are
// what is checked.
for (const [ms, short, long] of [
  [0, '0s', '0 secs'],
  [1000, '1s', '1 sec'],
  [59_000, '59s', '59 secs'],
  [60_000, '1m 00s', '1 min, 0 secs'],
  [61_000, '1m 01s', '1 min, 1 sec'],
  [3_599_000, '59m 59s', '59 mins, 59 secs'],
  [3_600_000, '1h 00m', '1 hr, 0 secs'],
  [3_661_000, '1h 01m', '1 hr, 1 min, 1 sec'],
  // A browser clock behind the server must not produce "running for
  // -4 seconds", which reads as a broken fleet rather than a skewed
  // clock.
  [-5000, '0s', '0 secs'],
] as [number, string, string][]) {
  check(`elapsed(${ms}) is ${short}`, elapsed(ms) === short)
  check(`elapsedLong(${ms}) is "${long}"`, elapsedLong(ms) === long)
}


console.log('\n== a remembered tab choice ==')
// The Vulns tab survives a reload. The failure worth testing is not
// "does it come back" but what happens when the stored value is one
// the code no longer knows: a renamed or removed tab leaves its old
// name in localStorage, and selecting it would render an empty view
// that a reload cannot clear, because the bad value is what gets
// read back every time.
{
  const TABS = ['all', 'secrets'] as const
  check('a stored tab is restored',
        readChoice('secrets', TABS, 'all') === 'secrets')
  check('nothing stored yet falls back',
        readChoice(null, TABS, 'all') === 'all')
  check('a tab that no longer exists falls back rather than sticking',
        readChoice('vulnerabilities', TABS, 'all') === 'all')
  check('and so does junk',
        readChoice('', TABS, 'all') === 'all'
        && readChoice('__proto__', TABS, 'all') === 'all')
}



// --------------------------------------------- rollup detail ordering
//
// Expanding a rollup row answers "what is this row made of". Two
// things were wrong with the answer: it came back in `Vuln.id` order,
// and it listed the same host twice under one vulnerability while the
// `hosts` column beside it counted DISTINCT hosts — so the table
// disagreed with itself on screen.
const v = (o: Partial<Record<string, unknown>>) => ({
  id: 1, target_id: 1, host: 'a.acme.example', project_code: 'ACME',
  title: 't', severity: 'info', status: 'open', triage: 'needs_investigating',
  port: null, protocol: null, description: null, remediation: null,
  external_id: null, created_at: '', updated_at: '', scanner: null,
  first_seen_at: null, last_seen_at: null, lifecycle: 'present',
  lifecycle_why: null, last_looked_at: null, ...o,
}) as never

console.log('\n== a rollup expansion is worst first, settled last ==')
{
  const rows = [
    v({ id: 1, severity: 'low' }),
    v({ id: 2, severity: 'critical', lifecycle: 'resolved' }),
    v({ id: 3, severity: 'critical' }),
    v({ id: 4, severity: 'critical', status: 'closed' }),
    v({ id: 5, severity: 'high' }),
  ]
  const got = [...rows].sort(byWorstFirst).map((r) => (r as { id: number }).id)
  // critical open, critical closed, critical resolved, high, low.
  // Resolved after closed: the scan looked and it was gone, which is
  // the one row nobody has to do anything about.
  check('severity first, then resolved last, then closed last',
        got.join(',') === '3,4,2,5,1', got.join(','))
}
{
  // `unconfirmed` must NOT sink with `resolved`: nothing that reports
  // it has run since, so its absence is unmeasured rather than fixed.
  const rows = [
    v({ id: 1, severity: 'high', lifecycle: 'resolved' }),
    v({ id: 2, severity: 'high', lifecycle: 'unconfirmed' }),
  ]
  const got = [...rows].sort(byWorstFirst).map((r) => (r as { id: number }).id)
  check('unconfirmed is not treated as resolved', got.join(',') === '2,1',
        got.join(','))
}

console.log('\n== a rollup expansion shows each thing once ==')
{
  const byHost = (x: { host: string; port: number | null }) =>
    `${x.host}\u0000${x.port ?? ''}`
  const rows = [
    v({ id: 10, host: 'h1.acme.example' }),
    v({ id: 11, host: 'h1.acme.example' }),   // the same thing, twice
    v({ id: 12, host: 'h2.acme.example' }),
  ]
  const got = collapse(rows, byHost as never)
  check('two rows for one host collapse to one', got.length === 2,
        String(got.length))
  check('...and say how many rows said it',
        got.find((g) => g.host === 'h1.acme.example')?.dupes === 2,
        JSON.stringify(got.map((g) => [g.host, g.dupes])))
  check('...while a host seen once is not marked',
        got.find((g) => g.host === 'h2.acme.example')?.dupes === 1)
}
{
  // The same title on two ports is two exposures, not one row seen
  // twice. Merging those would hide a genuine second one.
  const byHost = (x: { host: string; port: number | null }) =>
    `${x.host}\u0000${x.port ?? ''}`
  const got = collapse([
    v({ id: 20, host: 'h.acme.example', port: 443 }),
    v({ id: 21, host: 'h.acme.example', port: 8443 }),
  ], byHost as never)
  check('the same host on two ports stays two rows', got.length === 2,
        String(got.length))
}
{
  // Collapsing must never lower what the row reports.
  const byHost = (x: { host: string }) => x.host
  const got = collapse([
    v({ id: 30, host: 'h.acme.example', severity: 'low', status: 'closed' }),
    v({ id: 31, host: 'h.acme.example', severity: 'critical' }),
  ], byHost as never)
  check('the survivor is the worst of the group',
        got[0].severity === 'critical' && got[0].status === 'open',
        `${got[0].severity}/${got[0].status}`)
  // A verdict set on a collapsed `×2` row has to reach both rows, or the
  // rollup's triage count disagrees with the row just marked (#542).
  check('a collapsed row carries every member it stands for',
        eq(got[0].members.map((m) => m.id).sort(), [30, 31]),
        JSON.stringify(got[0].members))
  check('...and it links to that one', got[0].id === 31, String(got[0].id))
}

// ---------------------------------------------------------------
// Which shell sessions are unread
// ---------------------------------------------------------------
// Being wrong here is silent in both directions: a blink that never
// starts means a shell called back and nobody looked, and one that
// never stops means the operator stops believing it.
{
  resetUnseen()
  sessionSpoke('FALCON', 7)
  check('a session that spoke is unread', snapshot().has(key('FALCON', 7)))
  check('...and the engagement shows it', anyUnseen('FALCON'))
  check('...but only that engagement', !anyUnseen('ACME'))

  readingSession('FALCON', 7)
  check('opening it clears it', !snapshot().has(key('FALCON', 7)))
  check('...and the engagement goes quiet', !anyUnseen('FALCON'))

  sessionSpoke('FALCON', 7)
  check('output on the session being read does not blink at you',
        !anyUnseen('FALCON'))

  sessionSpoke('FALCON', 8)
  check('a different session still does', snapshot().has(key('FALCON', 8)))

  readingSession('FALCON', null)
  sessionSpoke('FALCON', 7)
  check('leaving the page makes the one you were reading unread again',
        snapshot().has(key('FALCON', 7)))

  // Ids are only unique within an installation's database, and an
  // operator can read several engagements at once.
  resetUnseen()
  sessionSpoke('FALCON', 1)
  check('two engagements do not share an id space',
        anyUnseen('FALCON') && !anyUnseen('ACME'))
  check('no project selected is never unread', !anyUnseen(null))

  // A set handed to useSyncExternalStore has to be the same object
  // until something actually changes, or React re-renders forever.
  const before = snapshot()
  sessionSpoke('FALCON', 1)
  check('a repeat of what we already know changes nothing',
        snapshot() === before)
  resetUnseen()
}

// ---------------------------------------------------------------
// Ports typed into a listener form
// ---------------------------------------------------------------
{
  check('commas separate', parsePorts('443,80').ports.join() === '443,80')
  check('so do spaces and newlines',
        parsePorts('443 80\n8443').ports.join() === '443,80,8443')
  check('the same port twice is one port',
        parsePorts('443, 443').ports.join() === '443')
  check('whitespace alone is nothing', parsePorts('   ').ports.length === 0)

  // Out of range is reported, not silently dropped: a form that
  // quietly discards what was typed is a form that opened fewer
  // ports than the operator believes.
  check('0 is not a port', parsePorts('0').bad.join() === '0')
  check('...nor is 65536', parsePorts('65536').bad.join() === '65536')
  check('...nor is a word', parsePorts('https').bad.join() === 'https')
  check('...and the good ones in the same box still land',
        parsePorts('443, nope, 8080').ports.join() === '443,8080')

  // The order is the point: a client's egress is usually filtered to
  // browser ports, so a callback on a high port is refused by their
  // firewall and the test then measures the firewall. Same list and
  // order as the agent's own callback feature.
  check('the suggested ports lead with the ones that get out',
        LIKELY_PORTS.join() === '443,80,8443,8080,8000,10000',
        LIKELY_PORTS.join())
}

// ---------------------------------------------------------------
// The PoC column's three words
// ---------------------------------------------------------------
//
// The strings come from the server (`app/pocwork.py`) and are
// compared against it HERE, because a column that renders
// `poc_state` by lookup shows the raw server string when the two
// disagree -- which looks like a styling bug and is actually two
// files holding different ideas of what a state is called.
{
  const py = readFileSync(join(process.cwd(), '..', 'backend', 'app',
                               'pocwork.py'), 'utf8')
  const of = (name: string) => {
    const m = py.match(new RegExp(`^${name} = "([^"]+)"`, 'm'))
    return m ? m[1] : `<${name} not found>`
  }
  const fromPython = [of('CONFIRMED'), of('UNCONFIRMED'), of('NOT_AVAILABLE')]
  check('the three states are spelled exactly as the server spells them',
        [...POC_STATES].sort().join('|') === fromPython.sort().join('|'),
        `ts=${[...POC_STATES].sort()} py=${fromPython.sort()}`)

  // Every state needs a label and a color, or the chip renders the
  // raw string in grey and reads as a bug.
  for (const st of POC_STATES) {
    check(`${st} has a label and a color`,
          !!POC_LABEL[st] && !!POC_COLOR[st])
  }

  // Proven first. Severity sorts worst-first; this sorts
  // most-evidence-first, which is the same instinct.
  const order = [...POC_STATES].sort((a, b) => POC_RANK[a] - POC_RANK[b])
  check('sorting puts a confirmed proof above an unconfirmed one',
        order[0] === 'Available, Confirmed', order[0])
  check('...and "none" last', order[2] === 'Not Available', order[2])
  check('every state has a rank, so none sorts as 9 by accident',
        POC_STATES.every((st) => typeof POC_RANK[st] === 'number'))
}

// ---------------------------------------------------------------
// Reading a JWT without verifying it
// ---------------------------------------------------------------
//
// The whole risk here is overclaiming. A decoded token looks
// authoritative, and the one word that must never appear is
// "valid": the signature cannot be checked without the key, so
// every claim below is what the token SAYS.
//
// Fixtures are built from `*.acme.example` and carry no real
// credential: the signature segment is the literal "sig".
{
  const LIVE = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdmMtYWNtZSIsIm'
    + 'V4cCI6NDEwMjQ0NDgwMCwiaXNzIjoiaHR0cHM6Ly9hdXRoLmFjbWUuZXhhbXBsZSJ9.c2ln'
  const EXPIRED = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsImV4cCI6'
    + 'MTAwMDAwMDAwMH0.c2ln'
  const NONE = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiIsImV4cCI6NDEwMjQ0NDgwMH0.'
  const NOEXP = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdmMifQ.c2ln'

  const live = decodeJwt(LIVE)
  check('a token decodes into its header and payload',
        live?.header.alg === 'HS256' && live?.payload.sub === 'svc-acme',
        JSON.stringify(live?.payload))
  check('...including who issued it',
        live?.payload.iss === 'https://auth.acme.example')
  check('...and a far-future exp reads as LIVE',
        !!live?.notes.some((n) => n.level === 'alarm' && n.text.includes('LIVE')),
        JSON.stringify(live?.notes.map((n) => n.text)))

  const old_ = decodeJwt(EXPIRED)
  check('an expired token says so',
        !!old_?.notes.some((n) => n.text.startsWith('Expired')),
        JSON.stringify(old_?.notes.map((n) => n.text)))
  check('...and is NOT alarming about being live',
        !old_?.notes.some((n) => n.text.includes('LIVE')))

  // alg:none means anyone can mint one. If a service accepts it
  // that is a finding in its own right, not a detail.
  const none = decodeJwt(NONE)
  check('alg "none" is called out as unsigned',
        !!none?.notes.some((n) => n.level === 'alarm'
                                  && n.text.includes('unsigned')),
        JSON.stringify(none?.notes.map((n) => n.text)))

  // The one people miss: a bearer token with no expiry is valid
  // until something revokes it, which is usually never.
  const noexp = decodeJwt(NOEXP)
  check('a token with no exp is called out, not treated as expired',
        !!noexp?.notes.some((n) => n.text.includes('does not expire')),
        JSON.stringify(noexp?.notes.map((n) => n.text)))

  // The assertion that matters most.
  for (const [name, t] of [['live', LIVE], ['expired', EXPIRED],
                           ['none', NONE], ['noexp', NOEXP]] as const) {
    const d = decodeJwt(t)
    check(`${name}: every decode carries the "not verified" caveat`,
          !!d?.notes.some((n) => n.text.startsWith('Not verified.')))
    check(`${name}: and never uses the word "valid" about the signature`,
          !d?.notes.some((n) => /\bvalid signature\b|\bsignature is valid\b/i
            .test(n.text)))
  }

  // Things that are not tokens must not produce a pane that
  // asserts they are.
  // Dotted things, because that is the only shape that gets as far
  // as decoding. A credential with no dots never reaches the check,
  // so one here would be testing the regex rather than the decoder
  // -- and a credential-shaped fixture in this repo is a fixture
  // the secrets hook has to be argued with, correctly.
  for (const notToken of ['', 'hello', 'a.b.c', '1.2.3',
                          'https://acme.example/a.b.c',
                          'app.min.js.map',
                          'eyJhbGciOiJIUzI1NiJ9.notbase64json.c2ln',
                          // Decodes to JSON, but an ARRAY, not an
                          // object -- a token's header and payload
                          // are both objects.
                          'WyJhIl0.WyJiIl0.c2ln',
                          // Header decodes; payload is a bare
                          // string. Both halves must be objects.
                          'eyJhbGciOiJIUzI1NiJ9.ImhlbGxvIg.c2ln']) {
    check(`${notToken.slice(0, 24) || '(empty)'} is not read as a JWT`,
          decodeJwt(notToken) === null && !looksLikeJwt(notToken))
  }

  check('looksLikeJwt agrees with decodeJwt on a real one',
        looksLikeJwt(LIVE))

  // Seconds, per RFC 7519 — but a library that emitted
  // milliseconds should not render as the year 55000.
  check('a NumericDate in seconds reads as the right year',
        claimTime(1000000000)?.getUTCFullYear() === 2001,
        String(claimTime(1000000000)?.getUTCFullYear()))
  check('...and one in milliseconds is not read as the year 55000',
        claimTime(1000000000000)?.getUTCFullYear() === 2001,
        String(claimTime(1000000000000)?.getUTCFullYear()))
  check('a non-numeric claim is not a time', claimTime('soon') === null)
}

// ---------------------------------------------------------------
// Making a shell's output readable without rewriting it
// ---------------------------------------------------------------
//
// A PTY echoes what you type and prints a prompt after it, so a
// faithfully stored transcript reads: the command, the echo of the
// command, the answer, the prompt. Two of those four are noise and
// one of them is not even text.
//
// The rule these enforce: cleaning may only REMOVE what the
// terminal itself added. Anything the host said survives, because
// the transcript is evidence.
{
  const ESC = '\u001B'
  check('a CSI sequence goes',
        clean(`sh-3.2$ ${ESC}[Khello`) === 'sh-3.2$ hello',
        JSON.stringify(clean(`sh-3.2$ ${ESC}[Khello`)))
  check('color goes too',
        clean(`${ESC}[0;31mred${ESC}[0m`) === 'red',
        clean(`${ESC}[0;31mred${ESC}[0m`))
  check('an OSC title goes',
        clean(`${ESC}]0;a title\u0007done`) === 'done',
        clean(`${ESC}]0;a title\u0007done`))
  check('CRLF becomes a newline, not a blank line',
        clean('a\r\nb') === 'a\nb', JSON.stringify(clean('a\r\nb')))
  // A bare CR is a terminal overwriting what it just drew. Without
  // a screen, the last thing written is the useful one.
  check('a progress bar keeps its last state',
        clean('10%\r50%\r100%') === '100%', clean('10%\r50%\r100%'))

  // What must NOT be touched.
  check('ordinary output is untouched',
        clean('uid=0(root) gid=0(wheel)') === 'uid=0(root) gid=0(wheel)')
  check('tabs and newlines survive, because they are content',
        clean('a\tb\nc') === 'a\tb\nc', JSON.stringify(clean('a\tb\nc')))

  // The echo. Only an exact first line, because anything looser
  // eats real output: `grep whoami /etc/passwd` prints lines
  // containing the word and losing the first would lose evidence.
  check('the shell echoing our command is dropped',
        dropEcho('whoami\nbrandon\n', 'whoami') === 'brandon\n',
        JSON.stringify(dropEcho('whoami\nbrandon\n', 'whoami')))
  check('...but a line that merely CONTAINS it is kept',
        dropEcho('whoami is a command\nbrandon\n', 'whoami')
          === 'whoami is a command\nbrandon\n')
  check('...and a grep whose first hit looks like the command is kept',
        dropEcho('whoami\n', 'grep whoami /etc/passwd') === 'whoami\n')
  check('no command means nothing to drop',
        dropEcho('output\n', null) === 'output\n')
  check('an echo with nothing after it leaves nothing',
        dropEcho('whoami\n', 'whoami') === '')

  // End to end, on the shape a real session produced.
  const out = `ls\r\nnotes.txt\r\nDesktop\r\n${ESC}[Ksh-3.2$ `
  check('a real PTY exchange renders as just its output',
        render(out, 'ls') === 'notes.txt\nDesktop\nsh-3.2$ ',
        JSON.stringify(render(out, 'ls')))
  check('nothing stored means nothing shown', render(null, 'ls') === '')
}

// ---------------------------------------------------------------
// What a "high entropy base64 string" actually is
// ---------------------------------------------------------------
//
// The detector is saying the characters are varied, not that the
// value is a credential. Most of them in a minified bundle decode
// to a sourcemap fragment, a compressed payload or a sentence of
// English, and seeing that answers it in a glance.
{
  const b64 = (s: string) => btoa(s)

  const prose = decodeB64(b64('the quick brown fox jumps over it'))
  check('prose decodes and is named as prose',
        prose?.kind === 'text'
        && prose.text?.startsWith('the quick brown'),
        JSON.stringify(prose?.text))
  check('...and says why that matters',
        !!prose?.notes.some((n) => n.includes('prose')),
        JSON.stringify(prose?.notes))

  const json = decodeB64(b64('{"type":"service_account","id":1}'))
  check('a JSON blob is recognised', json?.kind === 'json', json?.kind)
  check('...and points at the thing worth reading',
        !!json?.notes.some((n) => n.includes('service-account')))
  // Looks like JSON, is not. Must not claim it parsed.
  const notJson = decodeB64(b64('{not actually json at all here}'))
  check('something that merely looks like JSON is not called JSON',
        notJson?.kind !== 'json', notJson?.kind)

  // A CERTIFICATE header, not a private-key one. The branch is
  // the same -- any PEM block -- and a credential-shaped fixture
  // in this repo is one the secrets hook has to be argued with,
  // correctly. The note it emits still names the case that
  // matters.
  const pem = decodeB64(b64('-----BEGIN CERTIFICATE-----\nMIIEvQIBADANBg'))
  check('a PEM block is recognised', pem?.kind === 'pem', pem?.kind)
  check('...and says which PEM type would be the finding',
        !!pem?.notes.some((n) => n.includes('PRIVATE')),
        JSON.stringify(pem?.notes))

  const url = decodeB64(b64('postgres://user:pw@db.acme.example/app'))
  check('a connection string is recognised as a URL',
        url?.kind === 'url', url?.kind)

  // Binary must not render as a wall of replacement characters.
  // A realistic length: the 16-character floor exists so that a
  // short identifier is not decoded into noise, and a real gzip
  // blob in a bundle is far longer than that.
  const gzBytes = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
                   0x00, 0x03, 0xed, 0xbd, 0x07, 0x60, 0x1c, 0x49,
                   0x96, 0x62, 0x24, 0x2a, 0x61, 0x02, 0xf4, 0x6c]
  const gz = decodeB64(btoa(String.fromCharCode(...gzBytes)))
  check('gzip is named rather than shown as mojibake',
        gz?.kind === 'binary' && gz.text === null, JSON.stringify(gz?.kind))
  check('...by its magic bytes',
        !!gz?.notes.some((n) => n.includes('gzip')),
        JSON.stringify(gz?.notes))

  // The caveat, last, like the JWT pane's.
  for (const d of [prose, json, pem, url]) {
    check(`${d?.kind}: the caveat is the last note`,
          d?.notes[d.notes.length - 1].includes('High entropy only means'))
  }

  // Things that are not base64 must not produce a pane.
  for (const no of ['', 'short', 'not base64 at all!!',
                    'has spaces in it here', '====']) {
    check(`${no.slice(0, 20) || '(empty)'} is not decoded`,
          decodeB64(no) === null)
  }
}

{
  // --- a modal is a place, so it has a URL --------------------------
  //
  // Opening one used to be invisible to the address bar: a pasted link
  // naming a host opened it, and clicking that same host did not write
  // the URL. So the window could not be linked to, reloaded, or closed
  // with Back -- the three things a URL is for.
  //
  // The scheme: the PATH names an asset (a host, and under it a
  // service), a QUERY parameter names a window open on top of one.
  // `parts[3]` of a scoped path already means "host" for every view
  // there is, so spending it on a second meaning would make
  // /projects/ACME/vulns/1234 ambiguous with a host called 1234.
  const r = parseRoute('/projects/ACME/vulns/web01.acme.example', '')
  check('a host in the path opens that host',
        r.host === 'web01.acme.example' && r.view === 'vulns', JSON.stringify(r))

  const f = parseRoute('/projects/ACME/vulns', '?finding=1234')
  check('a finding in the query is read', f.finding === 1234, JSON.stringify(f))

  // Presence is the whole signal, so the junk cases all mean "nothing
  // is open" rather than "something is open and broken". A
  // hand-edited URL most often means exactly that.
  for (const q of ['?finding=', '?finding=nonsense', '?finding=0',
                   '?finding=-3', '?finding=1.5', '']) {
    const bad = parseRoute('/projects/ACME/vulns', q)
    check(`${q || '(no query)'} opens nothing`,
          bad.finding === undefined, JSON.stringify(bad))
  }

  // Both at once: a finding read from inside a host window.
  const both = parseRoute('/projects/ACME/targets/web01.acme.example',
                          '?finding=7')
  check('a host and a finding can both be open',
        both.host === 'web01.acme.example' && both.finding === 7,
        JSON.stringify(both))

  // Tabs and expansions ride in the query like a finding: presence is
  // the signal, and their values are validated by the view that owns
  // them, not here. All `parse`/`build` owe is to carry them through
  // unchanged.
  const t = parseRoute('/projects/ACME/vulns', '?tab=by-vuln&expand=web01.acme.example')
  check('a tab and an expansion in the query are read',
        t.tab === 'by-vuln' && t.expand === 'web01.acme.example', JSON.stringify(t))

  // `build` is the inverse: a URL with both set comes back with both,
  // and one without them gains none.
  for (const q of ['?tab=by-vuln&expand=web01.acme.example', '?tab=assets', '',
                   '?finding=7&expand=42']) {
    const rt = buildRoute(parseRoute('/projects/ACME/vulns', q))
    check(`round trip: /projects/ACME/vulns${q}`,
          rt === '/projects/ACME/vulns' + q, rt)
  }

  // A tab and a finding together: the rollups open on a named host with
  // a finding selected in it.
  const tf = parseRoute('/projects/ACME/vulns', '?tab=by-target&expand=web01.acme.example&finding=7')
  check('tab, expansion and finding can all be open',
        tf.tab === 'by-target' && tf.expand === 'web01.acme.example'
        && tf.finding === 7, JSON.stringify(tf))

  // `build` is the inverse and lives next to `parse` so the two cannot
  // drift -- the round trip is what says so.
  for (const path of ['/projects/ACME/vulns',
                      '/projects/ACME/targets/web01.acme.example',
                      '/projects/ACME/targets/web01.acme.example/services/tcp/443']) {
    check(`round trip: ${path}`,
          buildRoute(parseRoute(path, '')).split('?')[0] === path,
          buildRoute(parseRoute(path, '')))
  }
}

// ---------------------------------------------------------------------
// useLive refreshes only what an event can have changed.
// ---------------------------------------------------------------------
{
  check('a Ghost result refreshes the targets grid',
        touches(['targets', 'X', 'all', {}], ['agents', 'targets', 'services']))
  check('...and the stats',
        touches(['stats', 'X'], ['services']))
  check('...but not the signed-in user', !touches(['me'], ['agents', 'targets', 'vulns', 'web']))
  check('...nor the project list', !touches(['projects'], ['agents', 'targets']))
  check('...nor Slack status', !touches(['project-slack', 'X'], ['targets']))
  check('a Ghost task update refreshes the queues and not the grids',
        touches(['ghost-tasks', 'X'], ['agents']) && !touches(['targets', 'X'], ['agents']))
  check('an unknown kind still refreshes data', touches(['vulns', 'X'], ['something-new']))
  check('credentials events refresh provisioned accounts', touches(['test-accounts', 'X'], ['credentials']))
  check('generic data events also refresh provisioned accounts', touches(['test-accounts', 'X'], ['data']))
  check('an agent heartbeat alone does not refresh provisioned accounts', !touches(['test-accounts', 'X'], ['agents']))
  check('coverage refreshes when evidence or scope changes, not for a queue or heartbeat alone',
    ['targets', 'services', 'vulns', 'projects', 'logbook', 'acl', 'intel', 'web'].every(kind =>
      touches(['exploration-coverage', 'X'], [kind])) && !touches(['exploration-coverage', 'X'], ['agents']))
  check('...but never the static set', !touches(['me'], ['something-new']))
  check('a settings change does reach Slack status',
        touches(['project-slack', 'X'], ['settings']))
  check('nothing pending touches nothing', !touches(['targets'], []))
}

// ---------------------------------------------------------------------
// Filters that looked applied and filtered nothing.
// ---------------------------------------------------------------------
{
  const cols: ColumnDef[] = [
    { field: 'port', type: 'number' },
    { field: 'verb', type: 'singleSelect', valueOptions: ['GET', 'POST'] },
    { field: 'sev', valueGetter: (v: number) => v,
      filterValue: (r: { word: string }) => r.word },
    { field: 'kids', filterValue: (r: { kids: string[] }) => r.kids },
  ]
  const rows = [
    { id: 1, port: 443, verb: 'POST', sev: 0, word: 'critical', kids: ['aws', 'slack'] },
    { id: 2, port: null, verb: 'GET', sev: 3, word: 'low', kids: [] },
    { id: 3, port: 8, verb: 'get', sev: 2, word: 'medium', kids: ['github'] },
  ]
  const ids = (m: FilterModel) => filterRows(rows, m, cols).map((r) => r.id).join(',')
  const one = (field: string, operator: string, value: unknown): FilterModel =>
    ({ items: [{ id: 1, field, operator, value }] })
  check('an empty number cell is not 0: "port < 10" skips it',
        ids(one('port', '<', '10')) === '3', ids(one('port', '<', '10')))
  check('...and "= 0" does not match it', ids(one('port', '=', '0')) === '', ids(one('port', '=', '0')))
  check('...but "!= 443" keeps it', ids(one('port', '!=', '443')) === '2,3', ids(one('port', '!=', '443')))
  check('"is any of" with a single leftover value filters to it',
        ids(one('verb', 'isAnyOf', 'POST')) === '1', ids(one('verb', 'isAnyOf', 'POST')))
  check('filterValue is what a filter compares (word, not rank)',
        ids(one('sev', 'is', 'critical')) === '1', ids(one('sev', 'is', 'critical')))
  check('a list filterValue matches when any item does',
        ids(one('kids', 'is', 'github')) === '3', ids(one('kids', 'is', 'github')))
  const col = cols[1]
  check('switching to "is any of" wraps a single value',
        JSON.stringify(valueForOperator(col, 'isAnyOf', 'GET')) === '["GET"]')
  check('switching to "is" keeps the first of a list',
        valueForOperator(col, 'is', ['GET', 'POST']) === 'GET')
  check('switching to "is empty" drops the value',
        valueForOperator(col, 'isEmpty', 'GET') === undefined)
}

// ---------------------------------------------------------------------
// useLive's coalescing window.
//
// The hook debounced by resetting its timer on every event, which means a
// stream arriving faster than the window never reaches the end of it: the
// grid stops updating for exactly as long as the server keeps talking.
// Nothing else would have rescued it either — `refetchOnWindowFocus` is
// off, so the SSE stream is the only thing that refreshes anything.
// ---------------------------------------------------------------------
{
  check('an idle stream waits the short window',
        coalesceDelay(1_000, 0) === 250, String(coalesceDelay(1_000, 0)))
  check('inside the burst it keeps coalescing',
        coalesceDelay(1_200, 1_000) === 250, String(coalesceDelay(1_200, 1_000)))
  check('the last wait is clipped to the ceiling rather than overshooting it',
        coalesceDelay(2_900, 1_000) === 100, String(coalesceDelay(2_900, 1_000)))
  check('at the ceiling it refreshes instead of waiting again',
        coalesceDelay(3_000, 1_000) === 0, String(coalesceDelay(3_000, 1_000)))
  check('and past it, too',
        coalesceDelay(9_999, 1_000) === 0, String(coalesceDelay(9_999, 1_000)))

  // The real shape of the bug: a steady stream for ten seconds, each
  // event individually looking like a perfectly ordinary coalesce.
  //
  // 130ms, not a round number: at 100ms the burst lands EXACTLY on the
  // ceiling, where `Math.min(250, 2000 - 2000)` is 0 by arithmetic
  // rather than by the rule. This test passed against the bug until the
  // interval stopped dividing into the ceiling.
  let burst = 0
  let fired = 0
  let last = 0
  for (let t = 0; t <= 10_000; t += 130) {
    const d = coalesceDelay(t, burst)
    if (!burst) burst = t
    if (d === 0) { fired++; last = t; burst = 0 }
  }
  check('a sustained stream still refreshes rather than starving',
        fired >= 3, `fired ${fired} times in 10s`)
  check('...and never goes more than the ceiling without one',
        10_000 - last <= 2_000, `last refresh at ${last}ms`)
}

console.log('\n== reading a captured HTTP exchange (AS DRAWN) ==')
{
  // The ordinary case, CRLF: headers off, body kept whole.
  const crlf = 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!doctype html><html><body>hi</body></html>'
  check('CRLF response splits headers from body',
        eq(split(crlf), ['HTTP/1.1 200 OK\r\nContent-Type: text/html',
                         '<!doctype html><html><body>hi</body></html>']),
        JSON.stringify(split(crlf)))
  check('a text/html response renders', renderable(...split(crlf)) === true)

  // Same thing with bare LF: must split identically.
  const lf = 'HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><body>hi</body></html>'
  check('LF response splits headers from body',
        eq(split(lf), ['HTTP/1.1 200 OK\nContent-Type: text/html',
                       '<html><body>hi</body></html>']))
  check('LF text/html renders', renderable(...split(lf)) === true)

  // Body-only HTML with a blank line inside its own markup: the old
  // split cut at that blank line, leaving the status/markup in
  // `headers` and a fragment in `body` — the "shows captured bytes"
  // bug. It must now be treated as all body.
  const bodyOnly = '<!doctype html>\n<html>\n<body>\n\n<p>hi</p>\n</body>\n</html>'
  check('body-only HTML is all body, not split at an internal blank line',
        eq(split(bodyOnly), ['', bodyOnly]), JSON.stringify(split(bodyOnly)))
  check('body-only HTML is renderable', renderable(...split(bodyOnly)) === true)
  check('a body-only page draws from its first tag, no header leak',
        drawBody(split(bodyOnly)[1]).startsWith('<!doctype html>'))

  // Headers-only (a 204, or a body that was not captured): nothing to
  // draw, and NOT mistaken for bytes.
  const headersOnly = 'HTTP/1.1 204 No Content\r\nServer: nginx\r\n\r\n'
  check('headers-only capture has an empty body',
        split(headersOnly)[1] === '', JSON.stringify(split(headersOnly)))
  check('headers-only is not renderable', renderable(...split(headersOnly)) === false)

  // A missing blank line between headers and body: still separated at
  // the first HTML landmark rather than lost.
  const noBlank = 'HTTP/1.1 200 OK\nContent-Type: text/html\n<html><body>hi</body></html>'
  check('a dropped blank line still lifts the body off its headers',
        eq(split(noBlank), ['HTTP/1.1 200 OK\nContent-Type: text/html',
                            '<html><body>hi</body></html>']),
        JSON.stringify(split(noBlank)))
  check('and it renders', renderable(...split(noBlank)) === true)

  // Non-HTML: JSON and plain text go to the fallback, never the iframe.
  const json = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":true}'
  check('a JSON response is not renderable', renderable(...split(json)) === false)
  const jsonOnly = '{"ok":true,"items":[1,2,3]}'
  check('body-only JSON is not renderable', renderable(...split(jsonOnly)) === false)
  const textOnly = 'just some plain text, no tags here'
  check('body-only plain text is not renderable', renderable(...split(textOnly)) === false)

  // HTML with no <head> (a fragment): content type says html, so it
  // draws; and with headers absent, the signature still catches it.
  const noHead = 'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<div><h1>Report</h1><p>body</p></div>'
  check('HTML with no head still renders (by content type)',
        renderable(...split(noHead)) === true)
  const fragmentOnly = '<div><h1>Report</h1><p>body</p></div>'
  check('a headerless HTML fragment renders on its bytes',
        renderable(...split(fragmentOnly)) === true)

  // A content type that is html wins even if the stored body opens with
  // a header-looking line a loose split left behind: drawBody strips to
  // the first landmark so nothing leaks into the frame.
  const leaky = 'X-Leftover: 1\n<!doctype html><html><body>hi</body></html>'
  check('drawBody renders from the first landmark, dropping a leading leak',
        drawBody(leaky) === '<!doctype html><html><body>hi</body></html>')

  // Empty / absent input: the honest "nothing to draw" path.
  check('empty raw splits to two empty strings', eq(split(''), ['', '']))
  check('null raw splits to two empty strings', eq(split(null), ['', '']))
  check('an empty body is not renderable', renderable('', '') === false)

  // Leading blank lines are not a boundary.
  const leading = '\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>x</html>'
  check('leading blank lines are stripped before splitting',
        eq(split(leading), ['HTTP/1.1 200 OK\r\nContent-Type: text/html',
                            '<html>x</html>']),
        JSON.stringify(split(leading)))
}

// ---- evidence helpers (crawl notes, TLS, httpx fingerprints) -----------
{
  const n = parsePageNotes('found by crawling; endpoint read from JavaScript (jsluice); '
    + 'an OpenAPI/Swagger document; page type: login; API call: POST; '
    + 'form: POST /session (user, pass) [login]; form: GET /q')
  check('notes: page type', n.pageType === 'login')
  check('notes: form + kind', n.form && eq(n.formKinds, ['login']))
  check('notes: spec, api, js', n.spec && n.api && n.js)
  const none = parsePageNotes('found by crawling')
  check('notes: plain crawl has no badges',
        !none.form && !none.spec && !none.api && !none.js && none.pageType === null)
  check('notes: null / non-string never throw',
        parsePageNotes(null).pageType === null && parsePageNotes(42).form === false)
  check('humanBytes', humanBytes(0) === '0 B' && humanBytes(1536) === '1.5 KB'
        && humanBytes(null) === '' && humanBytes(5 * 1024 * 1024) === '5 MB')
  const now = Date.parse('2026-01-10T00:00:00Z')
  check('expiry: future', expiryNote({ not_after: '2026-01-20T00:00:00Z' }, now) === 'expires in 10 days')
  check('expiry: past', expiryNote({ not_after: '2026-01-07T00:00:00Z', expired: true }, now)
        === 'EXPIRED 3 days ago')
  check('expiry: unparseable', expiryNote({ not_after: 'nope' }, now) === '')
  check('addresses deduped across a/aaaa',
        eq(resolvedAddresses({ a: ['192.0.2.1', '192.0.2.2'], aaaa: ['2001:db8::1', '192.0.2.1'] }),
           ['192.0.2.1', '192.0.2.2', '2001:db8::1']))
  check('alt hostnames drop primary and dupes',
        eq(altHostnames('www.acme.example', ['WWW.acme.example', 'a.acme.example', 'A.acme.example']),
           ['a.acme.example']))
  check('asn label', asnLabel({ as_number: '64500', as_name: 'Acme Net', as_country: 'US' })
        === 'AS64500 Acme Net (US)')
  const f = packetFacts('https://a.acme.example/',
    'HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 2048\r\n\r\nbody',
    { final_url: 'https://a.acme.example/home', chain_status_codes: [301, 200], http2: true,
      cpe: ['cpe:/a:nginx:nginx'] })
  check('packet facts', f.webserver === 'nginx' && f.contentLength === '2 KB'
        && f.finalUrl === 'https://a.acme.example/home' && f.http2 && eq(f.chain, ['301', '200']))
  check('packet facts: same final_url suppressed',
        packetFacts('https://a/', null, { final_url: 'https://a/' }).finalUrl === null)
}

console.log('\n== known software paging ==')
{
  const originalFetch = globalThis.fetch
  const requests: URL[] = []
  globalThis.fetch = async (input) => {
    const url = new URL(String(input), 'https://oddjob.example')
    requests.push(url)
    return Response.json(url.searchParams.get('offset') === '0'
      ? { items: [{ id: 'one' }], total: 2, next_offset: 1 }
      : { items: [{ id: 'two' }], total: 2, next_offset: null })
  }
  try {
    const rows = await softwareApi.deployments('ACME & CO')
    check('software rows include subsequent API pages', eq(rows.items.map(r => r.id), ['one', 'two']) && rows.total === 2)
    check('software paging follows the server offset and preserves project scope',
      requests.length === 2 && requests[1].searchParams.get('offset') === '1'
      && requests.every(url => url.searchParams.get('project') === 'ACME & CO'))
  } finally { globalThis.fetch = originalFetch }
}

{
  // Stopping a scan cannot be undone, so the confirmation has to name
  // what it stops -- and say the output survives, or "terminate" reads
  // as "and lose what it found".
  const run = cancelQuestion({ id: 7, kind: 'nmap', subject: 'web.acme.example',
                               running: true, agent: 'edge-01' })
  check('a running task is TERMINATED, named, on its ghost',
    run.startsWith('Terminate running nmap on web.acme.example (on edge-01)?'))
  check('...and the confirmation says partial output is kept', run.includes('Partial output is kept'))
  const q = cancelQuestion({ id: 8, kind: 'nslookup', subject: 'a.acme.example', running: false })
  check('a queued one is only removed from the queue, and says nothing was sent',
    q.startsWith('Remove queued nslookup') && q.includes('Nothing has been sent'))
}

// Upstream (Reports workspace #375): a report history link survives a reload.
const reportRoute = parseRoute('/projects/ACME/reports', '?report=12&pane=history')
check('a report history link survives a reload', reportRoute.report === 12
  && reportRoute.pane === 'history'
  && buildRoute(reportRoute) === '/projects/ACME/reports?report=12&pane=history')
check('unrelated views do not open a report from query state',
  parseRoute('/projects/ACME/targets', '?report=12&pane=history').report === undefined)

console.log('\n== WAF evidence: what a record says, and what it does not ==')
{
  // "Not stated" is a real answer and is not "unknown": a body sent with
  // an empty box must reach the server as null, or the record claims a
  // state nobody chose.
  check('an untouched draft is "not stated", never "unknown"',
    waf.EMPTY_DRAFT.observed_result === '' && waf.EMPTY_DRAFT.product === '')
  const bare = waf.draftBody({ ...waf.EMPTY_DRAFT, endpoint: '  /api/login  ' })
  check('blank boxes are sent as null and the locator is trimmed',
    bare.endpoint === '/api/login' && bare.product === null
    && bare.observed_result === null && bare.note === null
    && bare.observed_at === null, JSON.stringify(bare))
  check('an undated record stays undated — the date is never filled in for you',
    bare.observed_at === null)

  // The server refuses a saved-capture record with nothing cited, on
  // create AND after an edit. Refusing it here says why before a request.
  const bad = waf.draftProblem({ ...waf.EMPTY_DRAFT, endpoint: '/x', source: 'saved_capture' })
  check('a saved-capture record with no exchange is refused, in words',
    !!bad && bad.includes('must cite one'), String(bad))
  check('...and quoting an exchange id clears it',
    waf.draftProblem({ ...waf.EMPTY_DRAFT, endpoint: '/x', source: 'saved_capture',
                       web_address_id: 12 }) === null)
  check('the same rule holds for a record being corrected',
    waf.draftProblem({ ...waf.EMPTY_DRAFT, endpoint: '/x', source: 'saved_capture',
                       web_address_id: null }) !== null)
  check('an endpoint is required', !!waf.draftProblem(waf.EMPTY_DRAFT))
  check('an unreadable date is refused rather than dropped silently',
    !!waf.draftProblem({ ...waf.EMPTY_DRAFT, endpoint: '/x',
                         observed_at: 'the other tuesday' }))

  // Provenance: a citation whose exchange is gone is CAPTURE MISSING,
  // said out loud, not downgraded to a quiet blank.
  check('a deleted capture is said, not blanked',
    waf.PROVENANCE.capture_deleted.missing
    && waf.PROVENANCE.capture_deleted.label === 'Capture missing')
  check('a record that never cited anything is not "missing"',
    !waf.PROVENANCE.recorded.missing && !waf.PROVENANCE.capture.missing)

  // The outcome menu offers "not stated" as its own choice, first, and
  // every reachability word behind it.
  check('the outcome menu leads with "not stated", then the four words',
    waf.OUTCOME_OPTIONS[0].value === ''
    && waf.OUTCOME_OPTIONS.map(o => o.value).join(',') === ',unknown,reachable,partial,blocked')
  check('every source has words for what it is',
    waf.SOURCE_OPTIONS.length === 3
    && waf.SOURCE_OPTIONS.every(s => s.label && s.meaning))

  // The inventory marker. The value it renders and the room the Host cell
  // reserves for it come from this one call, so a label and a reserve
  // cannot disagree -- and the literal is the one the correction asked
  // for, because "Blocked" alone reads as an ALIVE state beside UP.
  check('the inventory marks exactly the two states about the edge',
    waf.MARKED_REACHABILITY.join(',') === 'blocked,partial')
  check('the marker says what it is about',
    waf.wafMarkerLabel('blocked').text === 'WAF: Blocked'
    && waf.wafMarkerLabel('partial').text === 'WAF: Partial')
  // Three characters more than "Blocked" is where the room comes from: the
  // reserve is this length, and the marker draws exactly these glyphs.
  check('the reserve counts the context it draws',
    waf.wafMarkerLabel('blocked').length === waf.REACHABILITY.blocked.label.length + 5
    && waf.wafMarkerLabel('blocked').length === 'WAF: Blocked'.length)
  check('the summary strip and host window keep the unprefixed word',
    waf.REACHABILITY.blocked.label === 'Blocked')

  // A `datetime-local` value is wall time where the person is; the
  // server stores an instant. Round-tripping must not shift it.
  const iso = waf.observedAtIso('2026-08-02T10:30')
  check('a wall time is sent as the instant it names',
    !!iso && waf.observedAtLocal(iso) === '2026-08-02T10:30', String(iso))
  check('no date is no date', waf.observedAtIso('') === null
    && waf.observedAtLocal(null) === '')
}


// ------------------------------------------------- the account recorder
//
// A recording drives a browser on a client's host. The parts here are the
// ones where being wrong is silent: an origin that is accepted with a
// path in it records from somewhere the operator did not choose; a
// dropped socket reported as "cancelled" claims a browser stopped and a
// flow was stored neither of which happened; a TLS switch offered as
// though it were a site setting invites somebody to turn verification off
// for an application real users sign in to.
console.log('\n== the recorder: origin, trace, lifecycle ==')
{
  // The origin the operator typed is what the recording is FOR. The
  // server normalises and would record from the origin of a URL with a
  // path in it; refusing it here is the difference between "recorded from
  // where I meant" and a flow that starts somewhere else.
  check('a bare https origin is accepted',
    rec.originProblem('https://app.acme.example') === null)
  check('and normalises to the origin without a trailing slash',
    rec.normaliseOrigin('https://App.ACME.example/') === 'https://app.acme.example')
  check('a port that is not the scheme default is kept',
    rec.normaliseOrigin('https://app.acme.example:8443') === 'https://app.acme.example:8443')
  check('a default port is dropped, as the server drops it',
    rec.normaliseOrigin('https://app.acme.example:443') === 'https://app.acme.example')
  check('a path is refused rather than silently narrowed',
    rec.originProblem('https://app.acme.example/login') === 'has-path'
    && rec.normaliseOrigin('https://app.acme.example/login') === null)
  check('a query is refused', rec.originProblem('https://app.acme.example/?next=1') === 'has-query')
  check('userinfo in the address is refused: it would be stored and sent',
    rec.originProblem('https://u:p@app.acme.example') === 'has-userinfo')
  check('a non-http scheme is refused', rec.originProblem('ftp://files.acme.example') === 'not-http')
  check('nonsense is not-a-url', rec.originProblem('app.acme.example') === 'not-a-url')
  check('an empty box says so', rec.originProblem('   ') === 'empty')
  check('every refusal has a sentence, not a code',
    Object.values(rec.ORIGIN_HELP).every((t) => t.length > 20
      && /[.!]$|example$|\/\/$/.test(t))
    && Object.keys(rec.ORIGIN_HELP).length === 6)

  // The trace is the operator's answer to "is it recording what I think".
  const line = (s: Record<string, unknown>) => rec.stepLine(s as never)
  check('a fill says which field by NAME, never a value',
    line({ kind: 'fill', secret: 'signup.password' }) === 'filled the signup password field')
  check('a goto says where, as a path',
    line({ kind: 'goto', url: 'https://app.acme.example/account/settings?tab=1' })
      === 'went to /account/settings?…')
  check('a click names the element it hit, not the whole selector',
    rec.shortSelector('#app > form > div:nth-child(2) > input[name=password]')
      === 'input (name=password)')
  check('an unnameable click still says something',
    rec.shortSelector('') === 'something on the page')
  check('a long selector is truncated rather than clipped by layout',
    rec.shortSelector('a'.repeat(100)).endsWith('…'))
  check('no step line can carry a secret: none of the kinds puts one in',
    ![...Object.values(rec.PHASE_LABEL)].some((t) => /{{|secret=/i.test(t))
    && line({ kind: 'human' }) === 'typed by you in the browser')

  // ---- the lifecycle. Each transition here differs from its neighbour
  // in what the operator is told and what is stored.
  const started = rec.reduce(rec.INITIAL, { t: 'start' })
  // `starting` is live: the socket is open from the POST, and a refusal
  // arrives as a close while the phase is still `starting`. Treating it
  // as not-yet-live swallowed that close and left the dialog "starting".
  check('starting is a phase, and already live enough to hear a refusal',
    started.phase === 'starting' && rec.isLive(started) && rec.canCancel(started))
  const job = { job: 7, token: 'tok', origin: 'https://app.acme.example', agent_id: 2,
                ws_path: '/api/credentials/live?job=7', desktop_ws_path: '/w?job=7' }
  const opened = rec.reduce(
    rec.reduce(started, { t: 'started', job }),
    { t: 'socket-open', of: 7 })
  check('the socket opening is waiting-for-a-browser, not live',
    opened.phase === 'waiting' && rec.isLive(opened))
  check('nothing can be finished with no steps, and it says why',
    !rec.canFinish(opened, 'x') && /Nothing has been recorded/.test(rec.finishHint(opened, 'x') ?? ''))
  const authenticated = rec.reduce(opened, { t: 'server', of: 7, msg: { t: 'hello' } })
  const attached = rec.reduce(authenticated, { t: 'server', of: 7, msg: { t: 'attached' } })
  check('attach makes it a desktop recording', attached.phase === 'desktop')
  check('a name is still required to finish',
    /name first/.test(rec.finishHint(attached, '  ') ?? ''))

  const withSteps = rec.reduce(attached, { t: 'server', of: 7,
    msg: { t: 'trace', events: 2, dropped: 1 } })
  check('native trace counts enable Finish without a draft of steps',
    rec.canFinish(withSteps, 'ACME user') && rec.finishHint(withSteps, 'ACME user') === null
    && withSteps.traceDropped === 1 && withSteps.draft.steps.length === 0)

  const saved = rec.reduce(rec.reduce(withSteps, { t: 'finish' }),
    { t: 'server', of: 7, msg: { t: 'saved', recording_id: 41, account_id: 12, label: 'ACME user' } })
  check('saved is saved, and names the ACCOUNT it stored',
    saved.phase === 'saved' && rec.savedRecordingId(saved.saved) === 12)
  // `recording_id` is the job id and is on every `saved`; the account is
  // not, when an existing account was linked. Reading the job id as the
  // account points the list at a row that may not exist.
  check('a recording id alone is not an account id',
    rec.savedRecordingId({ recording_id: 41 }) === null)
  check('one that names neither invents nothing',
    rec.savedRecordingId({}) === null && rec.savedRecordingId(null) === null)
  check('the trace is reported as kept when the server says so',
    /kept the traffic trace/.test(rec.savedTraceNote({ recording_id: 5, has_trace: true }) ?? ''))
  check('and its absence is stated, not glossed over',
    /without a trace/.test(rec.savedTraceNote({ recording_id: 5 }) ?? ''))
  check('Finish is finish-then-save, and `stop` is the end of the assignment',
    rec.reduce(rec.reduce(withSteps, { t: 'finish' },
      ), { t: 'server', of: 7, msg: { t: 'stop', reason: 'finished' } }).phase === 'saving'
    && /being stored/.test(rec.reduce(withSteps, { t: 'server', of: 7,
      msg: { t: 'stop', reason: 'finished' } }).note ?? ''))

  // The honest endings. A save that is refused puts the operator back in
  // the browser -- the flow is still there, and telling them it failed
  // while hiding the browser loses the recording.
  const refused = rec.reduce(rec.reduce(withSteps, { t: 'finish' }),
    { t: 'server', of: 7, msg: { t: 'error', detail: 'a test account needs a label', status: 422 } })
  check('a refused save returns to the recording, with the reason',
    refused.phase === 'desktop' && /needs a label/.test(refused.error ?? ''))
  const liveErr = rec.reduce(attached, { t: 'server', of: 7,
    msg: { t: 'error', detail: 'the browser is not connected', status: 409 } })
  check('an error during a live recording does not end it',
    liveErr.phase === 'desktop' && /not connected/.test(liveErr.error ?? ''))
  // Dismissing a notice is not cancelling: the trace has to survive it,
  // or a single failed click wipes a half-finished sign-up.
  const dismissed = rec.reduce(withSteps, { t: 'dismiss-error' })
  check('dismissing a notice keeps the recording and its steps',
    dismissed.phase === 'desktop' && dismissed.traceEvents === 2
    && dismissed.error === null)

  // A dropped socket is neither a cancel nor a save.
  const dropped = rec.reduce(attached, { t: 'socket-closed', of: 7,
    asked: false, sawHello: true })
  check('a dropped socket is "lost", never "cancelled"',
    dropped.phase === 'lost' && !/cancel/i.test(dropped.error ?? ''))
  // Before `hello` the server never opened the recording, so a close is a
  // refusal-to-open, not a connection that dropped: different sentence,
  // and one the operator can act on.
  const beforeHello = rec.reduce(attached, { t: 'socket-closed', of: 7,
    asked: false, sawHello: false })
  check('a close before the server opened the recording says so plainly',
    /before the server opened it/.test(beforeHello.error ?? '')
    && !/not known/.test(beforeHello.error ?? ''))
  const droppedAfterFinish = rec.reduce(rec.reduce(withSteps, { t: 'finish' }),
    { t: 'socket-closed', of: 7, asked: true, sawHello: true })
  check('a socket closing after Finish is still not called cancelled',
    droppedAfterFinish.phase === 'lost'
    && /not known/.test(droppedAfterFinish.error ?? ''))

  // A refusal sends its sentence as an `error` frame and then closes. The
  // close carries no `hello` before it, and the frame is the answer.
  const refusedOpen = rec.reduce(started, { t: 'socket-closed', of: 0,
    asked: false, sawHello: false, why: '', says: 'no ghost on ACME could run a browser' })
  check('a refusal carries the server\u2019s own sentence, shown as an error',
    refusedOpen.phase === 'failed'
    && refusedOpen.error === 'no ghost on ACME could run a browser')
  const refusedByReason = rec.reduce(started, { t: 'socket-closed', of: 0,
    asked: false, sawHello: false, why: 'wrong owner token for this recording' })
  check('a close reason with no frame is still its sentence',
    refusedByReason.phase === 'failed'
    && refusedByReason.error === 'wrong owner token for this recording')

  // Cancel is immediate and honest: the viewer goes at once so a
  // half-typed password is not left on screen, and nothing is stored.
  const cancelled = rec.reduce(attached, { t: 'cancel' })
  check('cancelling is final and stops being live at once',
    cancelled.phase === 'cancelled' && !rec.isLive(cancelled) && !rec.canCancel(cancelled))
  check('a server bye after cancel does not resurrect it',
    rec.reduce(cancelled, { t: 'server', of: 7, msg: { t: 'bye', reason: 'stopped' } }).phase === 'cancelled')
  check('a bye during a live recording is the cancel it is',
    rec.reduce(attached, { t: 'server', of: 7, msg: { t: 'bye', reason: 'stopped' } }).phase === 'cancelled')

  // A message about another job must not move this one.
  const other = rec.reduce(attached, { t: 'server', of: 6, msg: { t: 'saved', account_id: 1 } })
  check('a frame for a different job is ignored',
    other.phase === 'desktop' && other.saved === null)
  check('a bye for a finished job cannot cancel a new one',
    rec.reduce(rec.reduce(withSteps, { t: 'reset' }), { t: 'server', of: 7, msg: { t: 'bye' } })
      .phase === 'form')
  check('a saved frame for another job cannot mark this one saved',
    rec.reduce(attached, { t: 'server', of: 6, msg: { t: 'saved', account_id: 99 } }).phase
      === 'desktop')

  // The viewer: opening it is a state, and a server that sends no desktop
  // path is named as the contract mismatch it is rather than papered
  // over with a screenshot.
  check('no viewer asked for is "off"', rec.viewerState(opened, false) === 'off')
  check('asked for and not ready is connecting',
    rec.viewerState(rec.reduce(opened, { t: 'open-viewer' }), true) === 'connecting')
  check('ready is live', rec.viewerState(rec.reduce(opened, { t: 'viewer-ready' }), true) === 'live')
  check('the contract gap is named, with the field',
    /desktop_ws_path/.test(rec.NO_DESKTOP))
  check('an unknown frame is not a frame this build understands',
    rec.asServerFrame({ t: 'something-new' }) === null
    && rec.asServerFrame({ t: 'desktop_ready' })?.t === 'desktop_ready'
    && rec.asServerFrame('nope') === null)
}

console.log('\n== the recorder: certificate handling is per account ==')
{
  // Optional TLS bypass must never read as a global or session setting.
  check('the switch is off by default and says what turning it on accepts',
    /self-signed/.test(rec.TLS_WARNING)
    && /wrong host/.test(rec.TLS_WARNING)
    && /Do not use it/.test(rec.TLS_WARNING))
  check('the on-chip says checks are off, not that TLS is "insecure mode"',
    rec.TLS_ON_CHIP === 'TLS checks off')
  const off = rec.tlsState(false), on = rec.tlsState(true)
  check('off is described as normal verification',
    /normal verification/.test(off.label) && /stop/.test(off.hint))
  check('on is described as accepting any certificate, and how to undo it',
    /accepting any certificate/.test(on.label) && /Turn it off/.test(on.hint))
  // The three refusals the server makes, said before the click.
  check('a retired account\u2019s certificate setting is frozen',
    rec.tlsEditable({ retired_at: '2026-01-01', busy: false }, true).ok === false)
  check('a running recording or replay is why a change waits',
    /right now/.test(rec.tlsEditable({ retired_at: null, busy: true }, true).why ?? ''))
  check('read-only can look but not change it',
    rec.tlsEditable({ retired_at: null, busy: false }, false).ok === false)
  check('the ordinary case is editable, with nothing to explain',
    rec.tlsEditable({ retired_at: null, busy: false }, true).ok === true)
  // An account that never had the field must not sprout a warning.
  check('an absent allow_invalid_tls reads as off, and only true is on',
    accountsAllowInvalidTls({}) === false
    && accountsAllowInvalidTls({ allow_invalid_tls: undefined }) === false
    && accountsAllowInvalidTls({ allow_invalid_tls: true }) === true)
}

console.log('\n== the recorder: the plain-HTTP warning is said, not silenced ==')
{
  check('a secure page has nothing to warn about', rec.viewerWarning(true) === null)
  const w = rec.viewerWarning(false)
  check('plain HTTP says the page is not secure and what that means',
    !!w && /not secure/.test(w) && /readable on this network/.test(w))

  // The viewer works over plain HTTP only because nothing is disabled to
  // make it: the app authenticates the socket on its first frame and the
  // RFB handshake behind it is None. That is a claim about the source, so
  // it is checked against the source -- ignore-certificate flags in a
  // browser launch, a relaxed webSecurity, or an https-only assertion
  // turning up here would each be a different (and worse) product.
  const desktop = readFileSync(join('src', 'components', 'NativeDesktop.tsx'), 'utf8')
  const dialog = readFileSync(join('src', 'components', 'RecorderDialog.tsx'), 'utf8')
  const viewerSrc = desktop + dialog
  check('the viewer hands noVNC an already-open socket, not a URL',
    /new RFB\(el, sock,/.test(desktop) && !/new RFB\([^)]*["'`](ws|wss):/.test(desktop))
  // These two read the SOURCE, so they are compared on positions within
  // the file that actually contains the call -- an index into a different
  // string is -1 and would pass for the wrong reason.
  const rfbLib = join('src', 'components', 'NativeDesktop.tsx')
  const lib = readFileSync(rfbLib, 'utf8')
  // Matched as CODE SHAPES, not substrings: the file's own doc comment
  // mentions `new RFB(target, url)` and `binaryType`, and a bare indexOf
  // found those and compared prose against prose.
  const at = (re: RegExp) => lib.search(re)
  const binary = at(/sock\.binaryType\s*=\s*'arraybuffer'/)
  const construct = at(/=\s*new RFB\(/)
  const ready = at(/m\.t === 'ready'/)
  check('binaryType is set on the socket before RFB can receive a frame',
    binary > 0 && construct > 0 && binary < construct)
  // `handed` is set BEFORE the constructor, because the constructor
  // attaches the socket synchronously and the first RFB bytes can be
  // dispatched from inside it -- after which our handler must be gone.
  const handedAt = lib.indexOf('handed = true')
  check('RFB is constructed inside the ready handler, once, on the open socket',
    ready > 0 && ready < handedAt && handedAt < construct
    && (lib.match(/=\s*new RFB\(/g) ?? []).length === 1
    && /new RFB\(el, sock,/.test(lib))
  check('the viewer scales the remote screen and does not resize the session',
    /scaleViewport = true/.test(desktop) && /resizeSession = false/.test(desktop))
  check('the owner token goes in the first frame, never in a URL',
    /\{ t: 'auth', token \}/.test(desktop)
    && !/desktop_ws_path[^\n]*token/.test(viewerSrc)
    && !/ws_path[^\n]*token=/.test(viewerSrc))
  check('nothing in the viewer disables a browser security control',
    !/ignore-certificate|webSecurity\s*=\s*false|isSecureContext\s*=/.test(viewerSrc))
  check('and the operator is told about plain HTTP instead',
    /viewerWarning/.test(dialog))
  // The contract's order: `finish` ends the assignment, `save` stores the
  // flow and the trace. One without the other closes a browser and saves
  // nothing, or saves with the recorded origin still open.
  const fin = dialog.indexOf("socket.send(JSON.stringify({ t: 'finish' })")
  const sav = dialog.indexOf("socket.send(JSON.stringify({ t: 'save'")
  check('Finish sends finish, then save', fin > 0 && sav > fin)
  const load = desktop.indexOf("await import('@novnc/novnc')")
  const open = desktop.indexOf('const sock = new WebSocket(')
  check('noVNC load completes before WebSocket creation', load > 0 && open > load)

}


// ------------------------------------------------- optimistic toggles (#546)
//
// The store behind every toggle that saves on change. These are the
// orderings that are easy to get wrong and silent when wrong: a flip that
// waits, a failure that puts nothing back or says nothing, and an early
// answer overwriting a later click.
{
  /** A request the test answers by hand, in any order it likes. */
  const deferred = <T,>() => {
    let resolve!: (v: T) => void, reject!: (e: unknown) => void
    const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej })
    return { promise, resolve, reject }
  }
  const tick = () => new Promise((r) => setTimeout(r, 5))

  // Immediate flip, before the request has answered.
  {
    const st = new OptimisticStore()
    let server = false
    const req = deferred<{ kitchen_sink: boolean }>()
    let sent = 0
    const done = st.run({
      key: 'orders:ACME:kitchen_sink', next: true, label: 'turn the kitchen sink on',
      send: () => { sent++; return req.promise },
      reconcile: (r) => r.kitchen_sink,
      onSuccess: (r) => { server = r.kitchen_sink },
    })
    check('optimistic: the control flips before the server answers',
          st.value('orders:ACME:kitchen_sink', server) === true)
    check('optimistic: the request is sent once, after the flip', sent === 1)
    check('optimistic: pending while the request is out',
          st.pending('orders:ACME:kitchen_sink'))
    req.resolve({ kitchen_sink: true })
    check('optimistic: a successful save resolves ok', (await done) === 'ok')
    check('optimistic: after success the control reads the server again, which agrees',
          !st.pending('orders:ACME:kitchen_sink')
          && !st.overridden('orders:ACME:kitchen_sink')
          && st.value('orders:ACME:kitchen_sink', server) === true)
  }

  // Failure: rolled back, and an alert naming the action and the reason.
  for (const [what, err, reason] of [
    ['non-2xx', new ApiError(403, 'project admin required'), 'project admin required'],
    ['network error', new TypeError('Failed to fetch'), 'network error (Failed to fetch)'],
  ] as const) {
    const st = new OptimisticStore()
    const notices: { severity: string; message: string }[] = []
    let settled = 0
    const req = deferred<unknown>()
    const done = st.run({
      key: 'routing:ACME:mode', next: 'geo', label: 'set routing to By region',
      send: () => req.promise, notify: (n) => notices.push(n),
      onSettled: () => { settled++ },
    })
    check(`optimistic (${what}): shows the new value while in flight`,
          st.value('routing:ACME:mode', 'mesh') === 'geo')
    req.reject(err)
    check(`optimistic (${what}): reports failed`, (await done) === 'failed')
    check(`optimistic (${what}): rolled back to the server value`,
          st.value('routing:ACME:mode', 'mesh') === 'mesh'
          && !st.pending('routing:ACME:mode'))
    check(`optimistic (${what}): one error alert naming the action and the reason`,
          notices.length === 1 && notices[0].severity === 'error'
          && notices[0].message.includes('set routing to By region')
          && notices[0].message.includes(reason),
          JSON.stringify(notices))
    check(`optimistic (${what}): settles so the view refetches the truth`, settled === 1)
  }

  // Timeout counts as a failure.
  {
    const st = new OptimisticStore()
    const notices: string[] = []
    const out = await st.run({
      key: 'ghost:ACME:7:paused', next: true, label: 'stop accepting work on edge-01',
      send: () => new Promise<never>(() => {}), timeoutMs: 20,
      notify: (n) => notices.push(n.message),
    })
    check('optimistic (timeout): a request that never answers fails and rolls back',
          out === 'failed' && st.value('ghost:ACME:7:paused', false) === false)
    check('optimistic (timeout): the alert says it timed out',
          notices.length === 1 && notices[0].includes('no answer after'), notices[0])
  }

  // Last click wins, whatever order the answers come back in.
  {
    const st = new OptimisticStore()
    let cache = 0
    const writes: number[] = []
    const notices: string[] = []
    const first = deferred<{ max_parallel: number }>()
    const second = deferred<{ max_parallel: number }>()
    const run = (n: number, req: Promise<{ max_parallel: number }>) => st.run({
      key: 'routing:ACME:max_parallel', next: n, label: `set Parallel to ${n}`,
      send: () => req, reconcile: (r) => r.max_parallel,
      onSuccess: (r) => { cache = r.max_parallel; writes.push(r.max_parallel) },
      notify: (x) => notices.push(x.message),
    })
    const a = run(4, first.promise)
    const b = run(8, second.promise)
    check('optimistic (last click): the newer click shows at once',
          st.value('routing:ACME:max_parallel', cache) === 8)
    // The newer answers first, then the older one lands late.
    second.resolve({ max_parallel: 8 })
    check('optimistic (last click): newest answer is ok', (await b) === 'ok')
    first.resolve({ max_parallel: 4 })
    check('optimistic (last click): the late answer is superseded', (await a) === 'superseded')
    check('optimistic (last click): the late answer never reached the cache or the screen',
          writes.join() === '8' && st.value('routing:ACME:max_parallel', cache) === 8)

    // And the other way round: older answers first while the newer is
    // still out — the screen keeps the newer choice.
    const c1 = deferred<{ max_parallel: number }>()
    const c2 = deferred<{ max_parallel: number }>()
    const x = run(2, c1.promise)
    const y = run(16, c2.promise)
    c1.resolve({ max_parallel: 2 })
    check('optimistic (last click): an older success does not overwrite a newer pick',
          (await x) === 'superseded'
          && st.value('routing:ACME:max_parallel', cache) === 16
          && st.pending('routing:ACME:max_parallel'))
    c2.resolve({ max_parallel: 16 })
    await y
    check('optimistic (last click): ends on the last click', cache === 16)

    // An older FAILURE while a newer click is out says nothing and
    // changes nothing: the newer click owns the control.
    const f1 = deferred<{ max_parallel: number }>()
    const f2 = deferred<{ max_parallel: number }>()
    const before = notices.length
    const p = run(1, f1.promise)
    const q = run(3, f2.promise)
    f1.reject(new ApiError(500, 'boom'))
    check('optimistic (last click): a superseded failure is silent and keeps the newer value',
          (await p) === 'superseded' && notices.length === before
          && st.value('routing:ACME:max_parallel', cache) === 3)
    f2.resolve({ max_parallel: 3 })
    await q
    await tick()
  }

  // Reconcile: the server's value wins over the one that was clicked.
  {
    const st = new OptimisticStore()
    let cache: number | null = null
    const req = deferred<{ parallel_override: number; max_parallel: number }>()
    const seen: number[] = []
    const unsub = st.subscribe(() => seen.push(st.value('ghost:ACME:3:parallel', cache) ?? -1))
    const done = st.run({
      key: 'ghost:ACME:3:parallel', next: 32 as number | null, label: 'set Parallel to 32',
      send: () => req.promise,
      // The engagement ceiling holds it to 5.
      reconcile: (r) => r.max_parallel,
      onSuccess: (r) => { cache = r.max_parallel },
    })
    req.resolve({ parallel_override: 32, max_parallel: 5 })
    await done
    unsub()
    check('optimistic (reconcile): ends on the server value, not the click',
          st.value('ghost:ACME:3:parallel', cache) === 5)
    check('optimistic (reconcile): goes click -> server value, never back to the old one',
          seen[0] === 32 && seen.slice(1).every((v) => v === 5), seen.join())
  }

  check('optimistic: failureReason keeps a server detail whole',
        failureReason(new ApiError(409, 'a recording is using this account')) ===
          'a recording is using this account')
}

// ------------------------------------ optimistic triage and severity (#552)
//
// The Vulns view's group verdicts: one request flipping many findings,
// a server that can refuse some of them, and rollup counts that have to
// move with the flip. The orderings that matter, driven by hand.
{
  const deferred = <T,>() => {
    let resolve!: (v: T) => void, reject!: (e: unknown) => void
    const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej })
    return { promise, resolve, reject }
  }
  type Ans = { changed: number; refused: number[] }
  const ids = [11, 12, 13]
  const server: Record<number, string> =
    { 11: 'needs_investigating', 12: 'needs_investigating', 13: 'false_positive' }
  const shown = (st: OptimisticStore, id: number) => st.value(triageKey(id), server[id])
  const group = (st: OptimisticStore, req: Promise<Ans>, notes: string[],
                 verdict = 'true_positive', which = ids) =>
    st.runGroup<string, Ans>({
      keys: which.map(triageKey), next: verdict,
      label: triageAction(which.length, verdict),
      send: () => req,
      refused: (r) => ({ keys: r.refused.map(triageKey), reason: 'no write access' }),
      notify: (n) => notes.push(n.message),
    })

  // The group flips every member at once.
  {
    const st = new OptimisticStore()
    const req = deferred<Ans>()
    const notes: string[] = []
    const done = group(st, req.promise, notes)
    check('triage group: every member flips before the server answers',
          ids.every((id) => shown(st, id) === 'true_positive'))
    check('triage group: every member is pending', ids.every((id) => st.pending(triageKey(id))))
    req.resolve({ changed: 3, refused: [] })
    check('triage group: all accepted is ok', (await done) === 'ok')
    check('triage group: no alert when nothing was refused', notes.length === 0)
    check('triage group: overrides dropped once settled',
          ids.every((id) => !st.overridden(triageKey(id))))
  }

  // Partial refusal: only the refused id goes back, one alert names it.
  {
    const st = new OptimisticStore()
    const req = deferred<Ans>()
    const notes: string[] = []
    const seen: string[] = []
    const unsub = st.subscribe(() => seen.push(ids.map((id) => shown(st, id)[0]).join('')))
    let held!: () => void
    const landed = new Promise<void>((r) => { held = r })
    const done = st.runGroup<string, Ans>({
      keys: ids.map(triageKey), next: 'true_positive',
      label: triageAction(3, 'true_positive'),
      send: () => req.promise,
      refused: (r) => ({ keys: r.refused.map(triageKey), reason: 'no write access' }),
      notify: (n) => notes.push(n.message),
      // The refetch: held open so the in-between state can be read.
      onSuccess: () => landed,
    })
    req.resolve({ changed: 2, refused: [12] })
    await new Promise((r) => setTimeout(r, 5))
    check('triage partial: the refused finding is back at once',
          shown(st, 12) === 'needs_investigating' && !st.overridden(triageKey(12)))
    check('triage partial: the accepted ones keep the new verdict while the refetch is out',
          shown(st, 11) === 'true_positive' && shown(st, 13) === 'true_positive'
          && !st.pending(triageKey(11)))
    check('triage partial: exactly one alert, naming the count and the reason',
          notes.length === 1 && notes[0].includes('mark 3 findings true positive')
          && notes[0].includes('1 of 3') && notes[0].includes('no write access')
          && notes[0].includes('the other 2 were saved'), notes.join(' | '))
    // The refetch lands with the two the server stored.
    server[11] = 'true_positive'; server[13] = 'true_positive'
    held()
    check('triage partial: reports partial', (await done) === 'partial')
    unsub()
    server[11] = 'needs_investigating'; server[13] = 'false_positive'
    check('triage partial: the accepted ones never showed the old verdict in between',
          seen.every((x) => x[0] === 't'), seen.join())
  }

  // Everything refused is a failure, still one alert.
  {
    const st = new OptimisticStore()
    const req = deferred<Ans>()
    const notes: string[] = []
    const done = group(st, req.promise, notes)
    req.resolve({ changed: 0, refused: ids })
    check('triage all refused: failed', (await done) === 'failed')
    check('triage all refused: every member back',
          ids.every((id) => shown(st, id) === server[id]))
    check('triage all refused: one alert, no "saved" clause',
          notes.length === 1 && notes[0].includes('3 of 3')
          && !notes[0].includes('saved'), notes[0])
  }

  // The whole request failing: all back, one alert, not three.
  {
    const st = new OptimisticStore()
    const req = deferred<Ans>()
    const notes: string[] = []
    const done = group(st, req.promise, notes)
    req.reject(new ApiError(500, 'database is locked'))
    check('triage group failure: failed', (await done) === 'failed')
    check('triage group failure: all back',
          ids.every((id) => shown(st, id) === server[id] && !st.overridden(triageKey(id))))
    check('triage group failure: a single alert with the reason and the count',
          notes.length === 1 && notes[0].includes('database is locked')
          && notes[0].includes('All 3 have been put back'), notes[0])
  }

  // Out of order: a ROW clicked after its group owns that row, whatever
  // order the two answers arrive in.
  {
    const st = new OptimisticStore()
    const g = deferred<Ans>()
    const r = deferred<Ans>()
    const notes: string[] = []
    const gDone = group(st, g.promise, notes, 'true_positive')
    const rDone = group(st, r.promise, notes, 'false_positive', [12])
    check('triage order: the row click shows over the group',
          shown(st, 12) === 'false_positive' && shown(st, 11) === 'true_positive')
    r.resolve({ changed: 1, refused: [] })
    check('triage order: the row answer is ok', (await rDone) === 'ok')
    // The group answers late -- and REFUSES 12. That refusal is about a
    // value nobody is looking at; it must neither put 12 back nor alert.
    g.resolve({ changed: 2, refused: [12] })
    check('triage order: the group still settles its other members',
          (await gDone) === 'ok')
    check('triage order: the late group answer did not overwrite or roll back the row',
          notes.length === 0, notes.join())
  }
  {
    // Group out, then a row inside it; the GROUP fails while the row is
    // still out. Only the members the group still owns go back.
    const st = new OptimisticStore()
    const g = deferred<Ans>()
    const r = deferred<Ans>()
    const notes: string[] = []
    const gDone = group(st, g.promise, notes, 'true_positive')
    const rDone = group(st, r.promise, notes, 'false_positive', [11])
    g.reject(new ApiError(503, 'restarting'))
    await gDone
    check('triage order: a failed group puts back only what it still owns',
          shown(st, 11) === 'false_positive' && st.pending(triageKey(11))
          && shown(st, 12) === server[12])
    check('triage order: ...and its alert counts only those',
          notes.length === 1 && notes[0].includes('All 2 have been put back'), notes[0])
    r.resolve({ changed: 1, refused: [] })
    await rDone
  }
  {
    // Every member re-clicked before the group answers: superseded, silent.
    const st = new OptimisticStore()
    const g = deferred<Ans>()
    const notes: string[] = []
    const gDone = group(st, g.promise, notes, 'true_positive', [11])
    const again = group(st, Promise.resolve({ changed: 1, refused: [] }), notes,
                        'false_positive', [11])
    await again
    g.reject(new ApiError(500, 'boom'))
    check('triage order: a fully superseded group is silent',
          (await gDone) === 'superseded' && notes.length === 0)
  }

  // Rollup counts move with the flip.
  {
    const base = { fp: 1, tp: 0, untriaged: 2 }
    const members = ids.map((id) => ({ id, triage: server[id] }))
    const flipped = shiftedCounts(base, members, () => 'true_positive')
    check('triage counts: a group to TP moves every member into TP',
          flipped.fp === 0 && flipped.tp === 3 && flipped.untriaged === 0,
          JSON.stringify(flipped))
    const same = shiftedCounts(base, members, (_id, s) => s)
    check('triage counts: nothing in flight leaves the server counts alone',
          JSON.stringify(same) === JSON.stringify(base))
    const benign = shiftedCounts(base, members,
      (id, s) => (id === 11 ? 'verified_benign' : s))
    check('triage counts: verified benign leaves the three buckets, as on the server',
          benign.untriaged === 1 && benign.fp === 1 && benign.tp === 0)
    check('triage counts: never below zero on a stale base',
          shiftedCounts({ fp: 0, tp: 0, untriaged: 0 }, members,
                        () => 'true_positive').untriaged === 0)
  }

  check('triage action: names one finding or how many',
        triageAction(1, 'false_positive') === 'mark this finding false positive'
        && triageAction(1200, 'true_positive') === 'mark 1,200 findings true positive'
        && triageAction(2, 'needs_investigating') === 'clear the verdict on 2 findings')

  // Severity reconciles to what the SERVER says the finding now is.
  {
    const st = new OptimisticStore()
    type Sev = { changed: number; refused: number[]; severity: string; severity_source: string }
    const req = deferred<Sev>()
    let cache = { severity: 'high', severity_source: 'scanner' }
    const seen: string[] = []
    const unsub = st.subscribe(() => seen.push(st.value('vuln:5:severity', cache.severity)))
    const done = st.run<string, Sev>({
      key: 'vuln:5:severity', next: 'low', label: 'set the severity to low',
      send: () => req.promise,
      reconcile: (r) => r.severity,
      onSuccess: (r) => { cache = { severity: r.severity, severity_source: r.severity_source } },
    })
    check('severity: the pick shows at once', st.value('vuln:5:severity', cache.severity) === 'low')
    // A server that stored something other than the pick (here: medium).
    req.resolve({ changed: 1, refused: [], severity: 'medium', severity_source: 'operator' })
    await done
    unsub()
    check('severity: ends on the server severity, not the pick',
          st.value('vuln:5:severity', cache.severity) === 'medium')
    check('severity: and the server\'s owner is what the cache holds',
          cache.severity_source === 'operator')
    check('severity: pick -> server value, never back to the old one',
          seen[0] === 'low' && seen.slice(1).every((x) => x === 'medium'), seen.join())
  }
}

// ---------------------------------------------------- nmap scripts mode
// #558: the dialog's preview must say which scripts run, and a
// contradiction with aggressive must stop the queue button, not reach
// the server as a 422.
{
  const tg = ['h.acme.example']
  const cur = nmapPlan(NMAP_DEFAULTS, tg, true, false)
  check('nmap curated: no scripts arg sent (the default)', !('scripts' in cur.args))
  check('nmap curated: preview shows the curated set',
        cur.argv.includes('--script <curated set>'), cur.argv)
  const ban = nmapPlan({ ...NMAP_DEFAULTS, scripts: 'banner' }, tg, true, false)
  check('nmap banner: scripts=banner sent', ban.args.scripts === 'banner')
  check('nmap banner: preview is --script banner only',
        ban.argv.includes('--script banner') && !ban.argv.includes('curated')
        && !ban.argv.includes('--script-args'), ban.argv)
  const none = nmapPlan({ ...NMAP_DEFAULTS, scripts: 'none' }, tg, true, false)
  check('nmap none: no --script in the preview', !none.argv.includes('--script'), none.argv)
  for (const scripts of ['none', 'banner'] as const) {
    const p = nmapPlan({ ...NMAP_DEFAULTS, scripts, aggressive: true }, tg, true, false)
    check(`nmap ${scripts}+aggressive: blocked`, p.blockers.length > 0, p.blockers.join())
    const os = nmapPlan({ ...NMAP_DEFAULTS, scripts, osDetect: true }, tg, true, false)
    check(`nmap ${scripts}+OS detection: allowed`, os.blockers.length === 0, os.blockers.join())
  }
  const udp = nmapPlan({ ...NMAP_DEFAULTS, scan: 'udp' }, tg, true, false)
  check('nmap udp: top 100', UDP_TOP_PORTS === 100
        && udp.argv.includes('--top-ports 100'), udp.argv)
}

{
  const from = parseRoute('/projects/ACME/software',
                          '?tab=fleet&expand=1%3Adep-a&finding=7&filter=x&logic=or')
  const to = buildRoute(switchView(from, 'ghosts', from.project), '')
  check('switching page leaves the old page\'s settings behind',
        to === '/projects/ACME/ghosts', to)
  const open = parseRoute('/projects/ACME/reports', '?report=7&poc=3&secret=2&packet=4&tab=a')
  const other = buildRoute(switchProject(open, 'BETA'), '')
  check('switching engagement closes what was open',
        other === '/projects/BETA/reports?tab=a', other)
  const ghost = parseRoute('/projects/ACME/ghosts', '?shell=11&tab=tasks')
  check('changing only the Ghost tab leaves its terminal open',
    switchView(ghost, 'ghosts', ghost.project) === ghost)
  const away = buildRoute(switchView(ghost, 'vulns', ghost.project), '')
  check('leaving Ghosts closes its open terminal',
    away === '/projects/ACME/vulns', away)
}

{
  // Signed in with `next` still in the bar, including after Back.
  const had = (globalThis as { window?: unknown }).window
  const settle = (from: string) => {
    let url = new URL(from, 'https://oddjob.example')
    ;(globalThis as { window?: unknown }).window = {
      get location() { return url },
      history: { replaceState: (_s: unknown, _t: string, to: string) => {
        url = new URL(to, url) } },
    }
    settleNext()
    return url.pathname + url.search
  }
  for (const [label, from, want] of [
    ['followed from the root', '/?next=%2Fprojects%2FACME%2Fvulns', '/projects/ACME/vulns'],
    ['followed from the project list', '/projects?next=%2Fprojects%2FACME%2Fvulns',
     '/projects/ACME/vulns'],
    ['only removed elsewhere', '/projects/ACME/ghosts?next=%2Fprojects%2FBETA%2Fvulns&tab=a',
     '/projects/ACME/ghosts?tab=a'],
    ['a nested next is not carried', '/?next=%2Fprojects%2FACME%2Fvulns%3Fnext%3D%252Fx',
     '/projects/ACME/vulns'],
    ['a bad escape is removed', '/?next=%2Fprojects%2FACME%2Ftargets%2F%25', '/'],
    ['an off-site one is removed', '/?next=%2F%2Fevil.example', '/'],
  ]) {
    const got = settle(from)
    check(`next: ${label}`, got === want, got)
  }
  ;(globalThis as { window?: unknown }).window = had
}

// ---------------------------------------------------------------
// The open session and the open task are in the URL
// ---------------------------------------------------------------
{
  for (const [key, view, path] of [
    ['aitask', 'aitasks', '/projects/ACME/aitasks'],
    ['aitask', 'aitasks', '/aitasks'],
  ] as const) {
    const link = `${path}?${key}=12`
    const r = parseRoute(path, `?${key}=12`)
    check(`${link} opens it`, r.view === view && r[key] === 12, r)
    check(`${link} is written back the same`, buildRoute(r, '') === link, buildRoute(r, ''))
    check(`closing ${link} drops the key`,
          buildRoute({ ...r, [key]: undefined }, `?${key}=12`) === path)
    check(`${key}= with no id opens nothing`,
          parseRoute(path, `?${key}=x`)[key] === undefined)
    check(`${key} does not follow to another page`,
          buildRoute({ view: 'targets', project: 'ACME' }, `?${key}=12`)
            === '/projects/ACME/targets')
    check(`nor to another project`, !(key in switchProject(r, 'OTHER')))
  }
  const page = '/projects/ACME/aitasks'
  for (const agent of ['7', 'oversight']) {
    const link = `${page}?tab=sessions&aitask=12&agent=${agent}`
    const r = parseRoute(page, link.slice(page.length))
    check(`agent=${agent} opens it`, r.agent === agent && r.aitask === 12, r)
    check('and is written back', buildRoute(r, '') === link, buildRoute(r, ''))
    check('it goes with its task', buildRoute({ ...r, aitask: undefined, tab: undefined }, '') === page)
  }
  for (const bad of ['?agent=7', '?aitask=12&agent=x', '?aitask=12&agent=-1', '?aitask=12&agent=']) {
    check(`${bad} names no agent`, parseRoute(page, bad).agent === undefined)
  }
  for (const at of ['', '/projects/ACME']) {
    const old = `${at}/sessions?agenticSession=12`
    const r = parseRoute(`${at}/sessions`, '?agenticSession=12')
    check(`${old} opens the same task`, r.view === 'aitasks' && r.aitask === 12, r)
    check('and the address is rewritten', isAlias(`${at}/sessions`)
      && buildRoute(r, '?agenticSession=12') === `${at}/aitasks?aitask=12`,
          buildRoute(r, '?agenticSession=12'))
    check('the list goes to the list',
          buildRoute(parseRoute(`${at}/sessions`, ''), '') === `${at}/aitasks`)
  }
  check('a terminal session is not a task',
        parseRoute('/projects/ACME/sessions', '?session=12').aitask === undefined
        && parseRoute('/projects/ACME/targets', '?jail=3&session=12').session === 12)
}

// ---------------------------------------------------------------
// Columns dragged into another order
// ---------------------------------------------------------------
{
  const cols = ['a', 'b', 'c'].map((field) => ({ field }))
  const names = (x: { field: string }[]) => x.map((c) => c.field).join('')
  check('no saved order leaves the view\'s own', names(orderColumns(cols, [])) === 'abc')
  check('a saved order is applied', names(orderColumns(cols, ['c', 'a', 'b'])) === 'cab')
  check('a column added since keeps its place after its neighbour',
        names(orderColumns(cols, ['c', 'a'])) === 'cab')
  check('a saved name that no longer exists is ignored',
        names(orderColumns(cols, ['z', 'b', 'a', 'c'])) === 'bac')
  check('move before', moveColumn(['a', 'b', 'c'], 'c', 'a', false).join('') === 'cab')
  check('move after', moveColumn(['a', 'b', 'c'], 'a', 'b', true).join('') === 'bac')
  check('a drop on itself changes nothing',
        moveColumn(['a', 'b'], 'a', 'a', true).join('') === 'ab')
}

console.log('\n== the split between clouds ==')
{
  const eq = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)
  check('one cloud has no marker', eq(markers([100]), []))
  check('N clouds have N-1 markers', eq(markers([50, 30, 20]), [50, 80]))
  check('a marker changes only its two neighbors',
        eq(moveMarker([40, 30, 20, 10], 1, 60), [40, 20, 30, 10]))
  check('markers stop at each other', eq(moveMarker([40, 30, 30], 0, 95), [70, 0, 30])
        && eq(moveMarker([40, 30, 30], 1, 5), [40, 0, 60]))
  check('the range is what is between the neighbors', eq(markerRange([40, 30, 30], 1), [40, 100]))
  check('stacked markers: going right takes the last, left the first',
        markerFor([50, 0, 0, 50], 0, 5) === 2 && markerFor([50, 0, 0, 50], 2, -5) === 0
        && markerFor([50, 0, 50], 1, 0) === 1)
  check('...so a cloud at 0% opens again from either side',
        eq(moveMarker([50, 0, 50], markerFor([50, 0, 50], 0, 9), 60), [50, 10, 40])
        && eq(moveMarker([50, 0, 50], markerFor([50, 0, 50], 1, -9), 40), [40, 10, 50]))
  check('a typed share is taken from the rest in proportion',
        eq(setShare([50, 30, 20], 0, 0), [0, 60, 40]) && eq(setShare([100, 0], 0, 40), [40, 60]))
  check('one cloud is always 100', eq(setShare([100], 0, 30), [100]))
  check('a cloud turned on gets an equal part',
        eq(withClouds({ aws: 100 }, ['aws', 'gcp']), { aws: 50, gcp: 50 })
        && eq(withClouds({ aws: 60, gcp: 40 }, ['aws', 'digitalocean', 'gcp']),
              { aws: 40, digitalocean: 33, gcp: 27 }))
  check('a cloud turned off leaves its part to the rest',
        eq(withClouds({ aws: 50, gcp: 30, azure: 20 }, ['gcp', 'azure']), { gcp: 60, azure: 40 }))
  check('3 at 50/50 is 2 and 1, as on the server',
        explainSplit(3, ['AWS', 'DigitalOcean'], [50, 50])
          === 'at 3 Ghosts: AWS 2, DigitalOcean 1')
  check('...or 1 and 2 when the fleet already is',
        eq(largestRemainder(3, [50, 50], [1, 2]), [1, 2]))
  // Any run of edits, on any number of clouds.
  let seed = 11
  const rnd = (n: number) => { seed = (seed * 48271) % 2147483647; return seed % n }
  let broken = ''
  for (let n = 1; n <= 4; n++) {
    let s = largestRemainder(100, Array.from({ length: n }, () => 1))
    for (let k = 0; k < 2000 && !broken; k++) {
      const was = s
      s = n > 1 && rnd(2) ? moveMarker(s, rnd(n - 1), rnd(140) - 20) : setShare(s, rnd(n), rnd(101))
      if (s.reduce((a, b) => a + b, 0) !== 100 || s.some((v) => v < 0 || !Number.isInteger(v))) {
        broken = `${was} -> ${s}`
      }
    }
  }
  check('always whole and always 100, whatever is moved', !broken, broken)
}


console.log(`\n${'='.repeat(56)}\n  ${pass} passed, ${fail} failed\n${'='.repeat(56)}`)
process.exit(fail ? 1 : 0)
