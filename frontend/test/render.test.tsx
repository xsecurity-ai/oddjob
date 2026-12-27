/**
 * The table, actually rendered.
 *
 *     npm run test:logic
 *
 * `logic.test.ts` next door covers pure functions, and `tsc` covers
 * types, but neither of them would notice if the table rendered no rows
 * at all — which is the shape of every mistake available while moving a
 * grid from one library to another. So this one renders to a string and
 * reads the markup back.
 *
 * It is deliberately a small number of load-bearing questions:
 *
 *   - do rows appear, and only the columns that are showing
 *   - does a view's own `renderCell` reach the page
 *   - does a custom row key keep two rows that share an `id` (the Web
 *     table's parent row vanished exactly this way)
 *   - are the armed conditions chipped where they cannot be missed, and
 *     is a half-typed one correctly left alone
 *
 * react-dom/server, not a DOM: there is no jsdom in this project and
 * adding one to answer these would cost more than it returns. Nothing
 * here clicks anything — the pure half of that lives in logic.test.ts.
 *
 * It builds with `--splitting`, unlike `logic.test.ts`, because the
 * recorder imports noVNC lazily and noVNC uses top-level await: bundled
 * into one file that await is a hard esbuild error, and split out it is
 * the separate chunk the real Vite build produces anyway. The banner only
 * restores `require` for React's CJS internals under an ESM bundle. See
 * `test:logic` in package.json.
 *
 * The body is virtualised, and a server render attaches no refs, so the
 * grid never sees a scroll element here. Its `initialRect` is what makes
 * the first window of rows appear anyway — these row sets are a handful,
 * well inside that window, so "every row" still means all of them.
 */
import { renderToString } from 'react-dom/server'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { TableGrid, EmptyRows } from '../src/components/TableGrid'
import { DataTable } from '../src/components/DataTable'
import {
  PolicyPanel, bodyOf, draftOf, problemsOf, toggleAll, toggleCloud,
} from '../src/components/AutoscalingPanel'
import type { AutoscaleCloud, AutoscalePolicy } from '../src/lib/api'
import { TableToolbar } from '../src/components/TableToolbar'
import { AgentView } from '../src/components/AgentPanel'
import { TurnBlock } from '../src/components/AgentTurns'
import { SoftwareIntelligence } from '../src/components/SoftwareIntelligence'
import { SoftwareView } from '../src/views/SoftwareView'
import { CoverageDetail, CoverageView } from '../src/views/CoverageView'
import { parseHandsOnMinutes } from '../src/components/LogBook'
import { ExposureDetail, SoftwareExposure } from '../src/components/SoftwareExposure'
import { SoftwarePivot } from '../src/components/SoftwarePivot'
import { MarkdownView } from '../src/components/reportMarkdown'
import { IntelLines, IntelText } from '../src/components/IntelText'
import { NewReportBar } from '../src/views/reportsWidgets'
import type { ExposureRow } from '../src/lib/software'
import type { SoftwareDeploymentRow } from '../src/lib/software'
import softwareFixture from '../../scripts/fixtures/known-software.json'
import { AuthProvider } from '../src/lib/auth'
import { SEVERITY_COLOR } from '../src/lib/severity'
import { applyPalette, neon } from '../src/theme'
import type { AgentSession, AgentSessionBrief } from '../src/lib/api'
import type { ColumnDef, FilterModel } from '../src/lib/columns'
import { WafEvidence } from '../src/components/WafEvidence'
import { TriageButtons } from '../src/components/TriageButtons'
import { SecretsPanel } from '../src/components/SecretsPanel'
import type { SecretRow } from '../src/lib/api'
import { TestAccountsView } from '../src/views/TestAccountsView'
import { RecorderDialog } from '../src/components/RecorderDialog'
import { DesktopPlaceholder } from '../src/components/DesktopPlaceholder'
import { TLS_WARNING } from '../src/lib/recorder'
import type { Target, WafObservation, TestAccount } from '../src/lib/api'
import type { GhostRouting } from '../src/lib/api'
import { Routing } from '../src/views/GhostsView'
import { optimisticStore } from '../src/lib/optimistic'

let pass = 0, fail = 0
const check = (label: string, cond: boolean, extra = '') => {
  if (cond) { pass++; console.log(`  PASS  ${label} ${extra}`) }
  else { fail++; console.log(`  FAIL  ${label} ${extra}`) }
}

const hostileIntel = '<img src="https://acme.example/remote"> ![remote](https://acme.example/remote) [unsafe](javascript:alert(1))'
const intelMarkup = renderToString(<><IntelText text={hostileIntel} /><IntelLines lines={[[17, hostileIntel]]} /></>)
check('Intel text and matches never create links or request images',
  intelMarkup.includes('&lt;img') && intelMarkup.includes('javascript:alert') && !/<(?:img|a|link)\b/.test(intelMarkup))
// `<div role="row"`, not `role="row"`: the row and cell rules live in one
// stylesheet on the container, so the bare attribute selector also
// appears in the CSS that Emotion emits alongside the markup.
const rowCount = (html: string) => (html.match(/<div role="row"/g) ?? []).length

const coverageQueries = new QueryClient()
const coverageBase = {
  state: 'untouched', intents: 0, facts: 0, findings: 0, attempts: 0,
  hands_on_minutes: null, timed_attempts: 0,
  outcomes: { success: 0, failure: 0, partial: 0, inconclusive: 0, info: 0 },
  techniques: [], sweep_scanners: [], tcp_ports: 0, udp_ports: 0,
  intel_files: 0, http_captures: 0, open_services: 0, known_urls: 0,
  last_attempt_at: null, last_sweep_at: null, last_scan_at: null,
  last_test_at: null, last_fact_at: null,
}
const coverageFixture = {
  total_in_scope: 4, tested: 2, untested: 2, with_attempts: 1, truncated: true,
  open_services: 7, known_urls: 21,
  rows: [
    { ...coverageBase, host: 'planned.acme.example', state: 'planned', intents: 2 },
    { ...coverageBase, host: 'scan.acme.example', state: 'unscanned', tcp_ports: 4321,
      last_test_at: '2026-02-10T13:00:00Z' },
    { ...coverageBase, host: 'logged.acme.example', state: 'findings', attempts: 4,
      outcomes: { ...coverageBase.outcomes, inconclusive: 2 }, hands_on_minutes: 45, timed_attempts: 2,
      findings: 1, intel_files: 2, http_captures: 18, techniques: ['auth'], last_test_at: '2026-02-11T13:00:00Z' },
  ],
}
coverageQueries.setQueryData(['exploration-coverage', 'ACME'], coverageFixture)
const coverageMarkup = renderToString(<QueryClientProvider client={coverageQueries}>
  <CoverageView project="ACME" />
</QueryClientProvider>)
check('Coverage leads with the attack surface and ranks a compact activity comparison',
  ['Attack surface', 'Open services', 'Known URLs', '2 of 4 targets', 'Attempts count logbook entries', 'No test record', 'Scan only', '4 attempts',
    '2 files', '18 captures', 'Last test', '2 inconclusive', 'Surface totals cover the whole project'].every(s => coverageMarkup.includes(s))
    && !coverageMarkup.includes('4321')
    && coverageMarkup.indexOf('logged.acme.example') < coverageMarkup.indexOf('planned.acme.example'))
check('a truncated ledger does not call any visible row the project leader',
  !coverageMarkup.includes('>Most<') && !coverageMarkup.includes('>Tied most<'))
const loggedRow = coverageFixture.rows[2]
const coverageDetail = (row: typeof loggedRow) => renderToString(<CoverageDetail row={row} project="ACME" />)
check('expanded coverage reports partial time, zero and unknown without inferring runtime',
  coverageDetail(loggedRow).includes('45 minutes logged across 2 of 4 attempts')
    && coverageDetail({ ...loggedRow, hands_on_minutes: 0, timed_attempts: 1 }).includes('0 minutes logged across 1 of 4 attempts')
    && coverageDetail({ ...loggedRow, hands_on_minutes: null, timed_attempts: 0 }).includes('Unknown — no attempts report time'))
check('the logbook form distinguishes whole minutes, blank and invalid input',
  parseHandsOnMinutes('0') === 0 && parseHandsOnMinutes(' 45 ') === 45 && parseHandsOnMinutes(' ') === null
    && ['-1', '1.5', '1e2', 'x', '2147483648'].every(s => parseHandsOnMinutes(s) === undefined))
coverageQueries.setQueryData(['exploration-coverage', 'ACME'], {
  ...coverageFixture, truncated: false,
  rows: [...coverageFixture.rows, { ...coverageBase, host: 'another.acme.example', intel_files: 2 }],
})
const leaderMarkup = renderToString(<QueryClientProvider client={coverageQueries}>
  <CoverageView project="ACME" />
</QueryClientProvider>)
check('activity uses counts and explicit ranks rather than a made-up completion percentage',
  (leaderMarkup.match(/>Most</g) ?? []).length === 2
    && (leaderMarkup.match(/>Tied most</g) ?? []).length === 2
    && leaderMarkup.includes('not progress toward a testing goal'))

const rows = [
  { id: 1, host: 'a.acme.example', port: 443, status_code: 500, sev: 'low', secret: 'hunter2' },
  { id: 2, host: 'b.acme.example', port: 80, status_code: 404, sev: 'critical', secret: 'hunter2' },
  { id: 3, host: 'c.corp.example', port: 8080, status_code: 503, sev: 'high', secret: 'hunter2' },
]

const columns: ColumnDef[] = [
  { field: 'host', headerName: 'Host', flex: 2, minWidth: 180 },
  { field: 'port', headerName: 'Port', width: 90, type: 'number' },
  { field: 'status_code', headerName: 'Status', width: 90, type: 'number' },
  {
    field: 'sev', headerName: 'Severity', width: 110, type: 'singleSelect',
    valueOptions: ['critical', 'high', 'low'],
    renderCell: (p) => <span>sev:{String(p.value)}</span>,
  },
  // Credentials marks its secret column this way on purpose.
  { field: 'secret', headerName: 'Secret', width: 120, filterable: false, sortable: false },
]

console.log('== the table renders ==')
const loadingTable = renderToString(
  <QueryClientProvider client={new QueryClient()}>
    <DataTable rows={rows} columns={columns} loading />
  </QueryClientProvider>)
check('loading rows keep search available', /<input[^>]*placeholder="search"[^>]*>/.test(loadingTable))
check('loading shows a status instead of exposing old rows',
      loadingTable.includes('Loading rows…') && !loadingTable.includes('a.acme.example'))
check('loading prevents exporting old rows', /<button[^>]*disabled=""[^>]*>[^]*?Export<\/button>/.test(loadingTable))

const html = renderToString(
  <TableGrid rows={rows} columns={columns} columnVisibility={{ port: false }}
    sort={[{ field: 'host', sort: 'asc' }]} onSort={() => {}} density="compact"
    selectable rowSelection={{ '2': true }} onRowSelectionChange={() => {}}
    empty={<EmptyRows />} />)

check('every row is rendered, plus the header row',
      rowCount(html) === 4, String(rowCount(html)))
check('a visible column is there', html.includes('Host') && html.includes('Severity'))
check('a hidden column is not — this is the one that silently shows '
      + 'everything if the visibility model is dropped',
      !html.includes('>Port<'))
// `sev:` and the value are two text nodes, and the server renderer puts
// a comment between them, so this looks for both rather than the pair.
check('the view’s own renderCell reaches the page',
      html.includes('sev:') && html.includes('critical'))
check('a ticked row is ticked', html.includes('Mui-checked'))

console.log('\n== a row key the view chose ==')
// The Web table shows a URL group and then its exchanges beneath it, and
// the group's id IS one of those exchanges. Keyed on `id`, the parent
// disappears; this is that case, reduced.
const collide = [{ id: 7, host: 'group' }, { id: 7, host: 'child' }]
const plain = renderToString(
  <TableGrid rows={collide} columns={[{ field: 'host', headerName: 'Host', flex: 1 }]}
    columnVisibility={{}} sort={[]} onSort={() => {}} density="compact"
    selectable={false} rowSelection={{}} onRowSelectionChange={() => {}}
    empty={<EmptyRows />} />)
const keyed = renderToString(
  <TableGrid rows={collide} columns={[{ field: 'host', headerName: 'Host', flex: 1 }]}
    columnVisibility={{}} sort={[]} onSort={() => {}} density="compact"
    getRowId={(r) => `${r.id}-${r.host}`}
    selectable={false} rowSelection={{}} onRowSelectionChange={() => {}}
    empty={<EmptyRows />} />)
check('getRowId keeps both rows that share an id',
      rowCount(keyed) === 3, String(rowCount(keyed)))
check('and both are distinguishable',
      keyed.includes('group') && keyed.includes('child'))
check('without it they still render, so the key is about identity and '
      + 'not about whether anything appears',
      rowCount(plain) === 3, String(rowCount(plain)))

console.log('\n== the empty state ==')
const none = renderToString(
  <TableGrid rows={[]} columns={columns} columnVisibility={{}} sort={[]}
    onSort={() => {}} density="standard" selectable={false} rowSelection={{}}
    onRowSelectionChange={() => {}} empty={<EmptyRows />} />)
check('says so rather than rendering a blank box', none.includes('no rows'))
check('and still draws the headers', none.includes('Host'))

console.log('\n== several conditions, and saying so ==')
const model: FilterModel = {
  items: [{ id: 1, field: 'status_code', operator: '>=', value: '500' },
          { id: 2, field: 'host', operator: 'contains', value: 'acme' }],
  logicOperator: 'and',
}
const bar = renderToString(
  <TableToolbar columns={columns} filter={model} onFilter={() => {}} search=""
    onSearch={() => {}} columnVisibility={{}} onColumnVisibility={() => {}}
    density="compact" onDensity={() => {}} getExport={async () => ({ title: 't', columns: [], rows: [] })} />)
check('both conditions are chipped — a filtered table that looks '
      + 'unfiltered is the failure this exists to prevent',
      bar.includes('Status ≥ 500') && bar.includes('Host contains acme'))
check('the connective is shown, not assumed', bar.includes('showing rows where'))

const half: FilterModel = {
  items: [{ id: 1, field: 'host', operator: 'contains', value: 'acme' },
          { id: 2, field: 'port', operator: '=', value: '' }],
}
const halfBar = renderToString(
  <TableToolbar columns={columns} filter={half} onFilter={() => {}} search=""
    onSearch={() => {}} columnVisibility={{}} onColumnVisibility={() => {}}
    density="compact" onDensity={() => {}} getExport={async () => ({ title: 't', columns: [], rows: [] })} />)
check('a half-typed condition is not chipped, because it is not filtering',
      halfBar.includes('Host contains acme') && !halfBar.includes('Port ='))

// The panel itself is a MUI Popover, which renders through a portal and
// so produces nothing at all under renderToString — an assertion about
// its markup here would pass for the wrong reason whatever it claimed.
// What the panel offers is decided by `filterableColumns`, which is a
// pure function and is tested as one in logic.test.ts.

console.log('\n== the agent panel keeps every open thread mounted ==')
// The claim being tested is the one that makes a tab switch free: an
// inactive thread is HIDDEN, not unmounted, so the draft in it, its
// scroll position and a question still in flight all survive. Unmount
// the inactive ones and all three are silently thrown away, which
// looks identical until someone loses a half-written question.
const brief = (id: number, title: string | null,
               ordinal = id): AgentSessionBrief => ({
  id, project_code: 'ACME', title, opened_by: 'tester', closed: false,
  at: null, turn_count: 2, ordinal,
})
const thread = (id: number, text: string): AgentSession => ({
  id, project_code: 'ACME', title: text, opened_by: 'tester', closed: false,
  at: null,
  turns: [{ id, seq: 0, role: 'user', text, steps: [], author: 'tester',
            at: null }],
})

/** A client primed with what the panel would have fetched. `useQuery`
 *  reads the cache synchronously, so a server render sees the data
 *  without a request. */
function primed() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } } })
  qc.setQueryData(['agent-sessions', 'ACME'],
                  [brief(1, 'the crawl'), brief(2, 'the credential')])
  qc.setQueryData(['agent-session', 'ACME', 1], thread(1, 'what did the crawl find'))
  qc.setQueryData(['agent-session', 'ACME', 2], thread(2, 'is this credential worth anything'))
  return qc
}

/** An open panel with the cached conversations available. */
const mount = (qc: QueryClient, project: string | null = 'ACME') => renderToString(
  <QueryClientProvider client={qc}>
    <AgentView project={project} />
  </QueryClientProvider>)

// Stored preferences read localStorage.
const store: Record<string, string> = {}
;(globalThis as { window?: unknown }).window = {
  // The handle prompt asks the URL whether it is on a project page.
  location: { pathname: '/p/ACME' },
  localStorage: {
    getItem: (k: string) => store[k] ?? null,
    setItem: (k: string, v: string) => { store[k] = v },
    removeItem: (k: string) => { delete store[k] },
  },
}

const panel = mount(primed())

const allProjects = primed()
const globalStatus = { configured: true, provider: 'local', model: 'test',
  source: 'site', token_kind: 'none needed', allow_writes: false }
allProjects.setQueryData(['agent-status', null], { ...globalStatus, tools: ['create_project'] })
const creationPanel = mount(allProjects, null)
check('All projects offers a creation prompt without a shared project thread',
      creationPanel.includes('can create projects') &&
      creationPanel.includes('Create a project named') && !creationPanel.includes('the crawl'))
allProjects.setQueryData(['agent-status', null], { ...globalStatus, tools: [] })
const readOnlyPanel = mount(allProjects, null)
check('All projects does not suggest creation with writes disabled',
      readOnlyPanel.includes('read-only') && !readOnlyPanel.includes('Create a project named'))

// The transcript itself is filled by an effect, and effects do not
// run under renderToString, so the question here is how many threads
// are MOUNTED rather than what is written in them. Each one marks
// itself with `data-thread`.
const threads = (html: string) => (html.match(/data-thread="/g) ?? []).length
const closers = (html: string) =>
  (html.match(/aria-label="Close thread"/g) ?? []).length

check('a list entry per open thread on the engagement',
      panel.includes('the crawl') && panel.includes('the credential'))
check('each conversation can be closed', closers(panel) === 2, String(closers(panel)))
check('every thread is mounted, not only the one in front of you — '
      + 'this is what makes a tab switch keep the draft in the other',
      threads(panel) === 2, String(threads(panel)))
check('and the one not in front of you is hidden rather than dropped',
      panel.includes('display:none'))

// One thread used to get no strip, on the reasoning that a tab bar
// with one tab in it is chrome that explains nothing. That was right
// about the tab and wrong about the bar: the `+` lives in the strip
// now, so hiding it at one thread hid the only control that makes the
// second one -- which is to say the control was not in the thing it
// creates, and you had to already have two to find out how to get two.
const solo = new QueryClient({ defaultOptions: { queries: { retry: false } } })
solo.setQueryData(['agent-sessions', 'ACME'], [brief(1, 'the crawl')])
solo.setQueryData(['agent-session', 'ACME', 1], thread(1, 'what did the crawl find'))
const one = mount(solo)
check('a single thread still gets the list, with New chat above it',
      one.includes('New chat<'),
      `${closers(one)} close buttons, ${threads(one)} threads`)
check('...with its one tab, closable like any other',
      closers(one) === 1 && threads(one) === 1,
      `${closers(one)} close buttons, ${threads(one)} threads`)

// A thread nobody has named is labelled by its NUMBER. `'New thread'`
// was the label for every unused tab, which is the one case a label
// has to distinguish -- three of them side by side said nothing.
const unnamed = new QueryClient({ defaultOptions: { queries: { retry: false } } })
unnamed.setQueryData(['agent-sessions', 'ACME'],
                     [brief(7, null, 3), brief(8, null, 4)])
const nameless = mount(unnamed)
check('an unnamed thread is labelled by its number, not "New thread"',
      nameless.includes('Session 3') && nameless.includes('Session 4')
      && !nameless.includes('New thread'), nameless.slice(0, 0))


// Review the actual intelligence panels with cached API data. This catches
// missing provenance and empty tabs without pretending to click in a browser.
const software = new QueryClient({ defaultOptions: { queries: { retry: false } } })
const dossier = structuredClone(softwareFixture.find(d => d.name === 'Drupal')!)
software.setQueryData(['software-detail', 4], {
  id: 4, project_code: 'ACME', revision: 1,
  dossier: { ...dossier, evidence: [{ id: 'passive-observation', title: 'Example inventory export',
    source: 'Release manifest', claim: 'Reported version only.', recorded_at: '2026-01-01T12:00:00Z' }],
  deployments: dossier.deployments.map(deployment => ({ ...deployment, evidence_ids: ['passive-observation'],
    documentation: { status: 'blocked', notes: 'Waiting for inventory export.', updated_by: 'reviewer',
      updated_at: '2026-01-01T12:00:00Z' },
  })) },
})
software.setQueryData(['setup-required', 0], { setup_required: false })
software.setQueryData(['me', 0], { user: { username: 'researcher' }, projects: { ACME: 'user' } })
const softwareRow: SoftwareDeploymentRow = { id: '4:DRUPAL-1', software_id: 4, deployment_id: 'DRUPAL-1',
  software: 'Drupal', version: '≥10.1.0, <10.3.0', confidence: 50, confidence_by: 'Example research agent',
  target: 'www.acme.example', project_code: 'ACME', template_id: 'TPL-DRUPAL-2', template_revision: '2',
  template_has_result: true, source_count: 1, binary_count: 1, documentation_status: 'blocked' }
function intelligence(tab: string, section = '') {
  window.location.pathname = '/projects/ACME/software'
  window.location.search = `?expand=4:DRUPAL-1&tab=${tab}&section=${section}`
  return renderToString(<QueryClientProvider client={software}><AuthProvider>
    <SoftwareIntelligence row={softwareRow} />
  </AuthProvider></QueryClientProvider>)
}
const removedTab = intelligence('version')
check('removed version tab falls back to related links', removedTab.includes('aria-label="Related links"')
      && !removedTab.includes('Version &amp; confidence'))
check('sample evidence is explicitly illustrative', removedTab.includes('Illustrative data'))
const files = intelligence('files')
check('folder contains downloadable research artifacts and attachment control',
      files.includes('research.md') && files.includes('response.http') && files.includes('Add file'))
check('Intel keeps a file explorer, README entrypoint and separate preview', files.includes('README.md')
      && files.includes('aria-label="Intel files"') && files.includes('aria-label="Intel file preview"')
      && files.includes('aria-current="page"') && files.includes('progressive disclosure')
      && files.includes('Research and next steps'))
const templates = intelligence('templates')
check('template list has compact descriptions and a source column',
      templates.includes('aria-label="Nuclei templates"') && templates.includes('Source')
      && templates.includes('artificial header') && templates.includes('Attach template'))
check('only the version-generating template is starred',
      (templates.match(/aria-label="Primary version template"/g) ?? []).length === 1
      && /Primary version template[^]*?drupal-demo-fingerprint[^]*?r<!-- -->2/.test(templates))
check('code is not expanded into the template table', !templates.includes('id: oddjob-drupal-demo-r2'))
const malformedSourceRecord = structuredClone(software.getQueryData(['software-detail', 4])) as {
  dossier: { deployments: { intelligence: { templates: { source_url: string }[] } }[] }
}
malformedSourceRecord.dossier.deployments[0].intelligence.templates[0].source_url = 'https://example.com:bad'
software.setQueryData(['software-detail', 4], malformedSourceRecord)
check('an old malformed template source cannot crash the template pane',
      intelligence('templates').includes('https://example.com:bad'))
const references = intelligence('links')
check('related links use one two-column table', (references.match(/<th\b/g) ?? []).length === 2
      && references.includes('>Link<') && references.includes('>Details<')
      && references.includes('Drupal release packages') && references.includes('Drupal security advisories'))
const documentation = intelligence('documentation')
check('documentation shows passive status, notes and version provenance',
      documentation.includes('Waiting for inventory export.') && /Updated by (?:<!-- -->)?reviewer/.test(documentation)
      && documentation.includes('Reported version (unverified)') && documentation.includes('Release manifest'))
software.setQueryData(['me', 0], { user: { username: 'reader' }, projects: { ACME: 'readonly' } })
const readOnlyDocs = intelligence('documentation')
check('documentation opens in reading mode, with editing available only to writers',
      documentation.includes('Edit documentation') && !documentation.includes('Save documentation')
      && readOnlyDocs.includes('Waiting for inventory export.') && !readOnlyDocs.includes('Edit documentation'))
software.setQueryData(['me', 0], { user: { username: 'researcher' }, projects: { ACME: 'user' } })

software.setQueryData(['software-deployments', 'ACME'], { items: [softwareRow, {
  ...softwareRow, id: '5:EMPTY', software: 'nginx', template_id: null, source_count: 0, binary_count: 0,
}], total: 2 })
const split = renderToString(<QueryClientProvider client={software}><AuthProvider>
  <SoftwareView project="ACME" />
</AuthProvider></QueryClientProvider>)
check('selection opens a separate resizable pane',
      split.includes('aria-label="Resize software details"') && split.includes('aria-label="Software details"')
      && !split.includes('No template'))
software.setQueryData(['software-catalog', 'ACME'], {
  items: [{ id: 4, project_code: 'ACME', name: 'Drupal', vendor: 'Drupal Association', deployments: 2, documented: 1 }], total: 1,
})
window.location.search = '?tab=catalog'
const catalog = renderToString(<QueryClientProvider client={software}><AuthProvider>
  <SoftwareView project="ACME" />
</AuthProvider></QueryClientProvider>)
check('direct catalog tab shows product, vendor and documentation counts',
      catalog.includes('Drupal Association') && catalog.includes('Documented') && catalog.includes('>2<'))

const apacheRow: ExposureRow = {
  id: 'apache:http_server@2.4.49', key: 'apache:http_server@2.4.49', product: 'Apache HTTP Server',
  product_key: 'apache:http_server', vendor: 'apache', category: 'server', identity: 'alias',
  cpe: ['cpe:2.3:a:apache:http_server'], version: '2.4.49', version_kind: 'exact',
  version_confidence: 'reported', hosts: ['web1.acme.example', 'web2.acme.example'],
  endpoints: [{ host: 'web1.acme.example', port: 80, endpoint: 'web1.acme.example:80/tcp', label: 'Apache httpd',
    version_raw: '2.4.49', distro: '', confidence: 'reported', best_source: 'service', sources: ['Service 1'],
    conflicting_versions: ['2.4.48'], observed_at: null, software_id: 7, deployment_id: 'dep-1' }],
  noise: false, affected: [{ cve: 'CVE-2099-1001', verdict: 'affected', cvss: 7.5, severity: 'high', kev: true,
    kev_added: null, epss: 0.9, summary: 'Test record', ranges_recorded: true, exploit: true }],
  affected_total: 1, indeterminate: [], product_level_cves: 2, ranges_missing: 0,
  exploits: [{ edb_id: 990001, title: 'Acme test exploit', type: 'remote', verified: true, cves: ['CVE-2099-1001'] }],
  kev: true, max_cvss: 7.5, priority: 85, tier: 'critical', reasons: ['1 CISA KEV CVE(s) in range: CVE-2099-1001'],
  confirm: { kind: 'nuclei_confirm', args: { targets: ['http://web1.acme.example:80'], extra: '-etags authenticated -id CVE-2099-1001' }, note: 'n' },
}
const unknownRow: ExposureRow = { ...apacheRow, id: 'f5:nginx@?', key: 'f5:nginx@?', product: 'nginx', version: '',
  version_confidence: 'unknown', affected: [], affected_total: 0, exploits: [], kev: false, max_cvss: null,
  priority: 0, tier: 'info', reasons: ['version unknown: CVEs cannot be matched until one is established'], confirm: null }
software.setQueryData(['software-exposure', 'ACME', false], { items: [apacheRow, unknownRow], total: 2, hidden_noise: 3,
  caveat: 'Ranked from what this engagement has RECORDED.', summary: { groups: 2, with_affected_cves: 1, kev: 1,
  version_unknown: 1, ranges_missing: true } })
window.location.search = ''
software.setQueryData(['software-versions', 'ACME'], { items: [
  { id: '4:10.3', project_code: 'ACME', software_id: 4, software: 'Drupal', version: '10.3', pages: 7 },
  { id: '5:Unknown', project_code: 'ACME', software_id: 5, software: 'nginx', version: 'Unknown', pages: 3 },
], total: 2 })
const inventory = renderToString(<QueryClientProvider client={software}><AuthProvider>
  <SoftwareView project="ACME" />
</AuthProvider></QueryClientProvider>)
check('inventory is one expandable row per product and version',
      inventory.includes('>Drupal<') && inventory.includes('>10.3<') && inventory.includes('>nginx<')
      && inventory.includes('>Unknown<') && inventory.includes('>7<') && inventory.includes('class="chev"')
      && !inventory.includes('www.acme.example') && !inventory.includes('By Version'))
// Two products on one target collapse to one row in the target summary.
const byTarget = renderToString(<QueryClientProvider client={software}>
  <SoftwarePivot axis="target" loading={false} error={null} onIntel={() => {}}
    rows={[softwareRow, { ...softwareRow, id: '5:EMPTY', software: 'nginx' }]} />
</QueryClientProvider>)
check('By Target groups by target and counts the software on it',
      byTarget.includes('www.acme.example') && byTarget.includes('Software')
      && byTarget.includes('Deployments') && byTarget.includes('>2<'))
// Exposure still ranks with tier and KEV; it is one tab over now, rendered
// here directly the same way its detail test below is.
const exposure = renderToString(<QueryClientProvider client={software}>
  <SoftwareExposure project="ACME" onIntel={() => {}} />
</QueryClientProvider>)
check('Exposure ranks with tier and KEV',
      exposure.includes('Priority') && exposure.includes('critical') && exposure.includes('KEV')
      && exposure.indexOf('Apache HTTP Server') < exposure.indexOf('>nginx<'))
check('hidden noise and missing ranges are said, not silently dropped',
      exposure.includes('3 hidden') && exposure.includes('predate version-range storage'))
const detail = renderToString(<QueryClientProvider client={software}>
  <ExposureDetail row={apacheRow} project="ACME" onIntel={() => {}} />
</QueryClientProvider>)
check('exposure detail gives reasons, endpoints, CVEs, exploits and a confirmation action',
      detail.includes('Why this priority') && detail.includes('web1.acme.example:80/tcp')
      && detail.includes('CVE-2099-1001') && /EDB-(<!-- -->)?990001/.test(detail)
      && detail.includes('Queue nuclei confirmation') && /also seen: (<!-- -->)?2\.4\.48/.test(detail)
      && detail.includes('Intel'))
const unknownDetail = renderToString(<QueryClientProvider client={software}>
  <ExposureDetail row={unknownRow} project="ACME" onIntel={() => {}} />
</QueryClientProvider>)
check('an unknown version offers no confirmation and asks for the version',
      !unknownDetail.includes('Queue nuclei confirmation') && unknownDetail.includes('establish the version'))

console.log('\n== report preview ==')
const reportPreview = renderToString(<MarkdownView markdown={
  '# ACME review\n\n**Observation**\n\n<script>example</script>\n\n'
  + '![remote](https://images.acme.example/shot.png)\n\n[companion](companion/observation.txt)'
} />)
check('report headings and emphasis render', /<h2[^>]*>.*ACME review<.*<\/h2>/.test(reportPreview)
  && /<strong[^>]*>.*Observation<.*<\/strong>/.test(reportPreview))
check('the preview escapes HTML instead of rendering scripts', !reportPreview.includes('<script')
  && reportPreview.includes('&lt;script&gt;'))
check('the preview does not load remote images or navigate to relative files',
  !reportPreview.includes('<img') && !reportPreview.includes('href="companion/'))

const draftQueries = new QueryClient()
draftQueries.setQueryData(['report-packs', 'ACME'], [
  { id: 1, name: 'Customer summary', latest_revision: 2, latest_revision_id: 42 },
])
const draftForm = renderToString(<QueryClientProvider client={draftQueries}>
  <NewReportBar project="ACME" onClose={() => {}} onCreated={() => {}} />
</QueryClientProvider>)
check('a report can start from selected findings, pasted text, or a blank document',
  draftForm.includes('All findings') && draftForm.includes('Source text (optional)')
  && draftForm.includes('Customer summary') && draftForm.includes('Start blank'))
check('AI drafting starts disabled until a source is supplied',
  /<button\b[^>]*\bdisabled=""[^>]*>Draft one report from these sources<\/button>/.test(draftForm))
check('a blank selector says it means everything',
  ['All findings', 'All Targets', 'Any severity', 'One report per'].every(t => draftForm.includes(t)))
check('creating reports waits for the count',
  /<button\b[^>]*\bdisabled=""[^>]*>Create reports<\/button>/.test(draftForm))

console.log('\n== WAF evidence ==')
{
  // Fixtures are acme.example, like every other one here.
  const target = { host: 'web.acme.example', project_code: 'ACME',
                   web_services: 1 } as unknown as Target
  const rec = (over: Partial<WafObservation>): WafObservation => ({
    id: 1, target_id: 10, project_code: 'ACME', endpoint: '/api/login',
    product: null, observed_result: null, source: 'observation',
    observed_at: null, recorded_at: '2026-08-02T10:00:00Z', recorded_by: 'operator',
    note: null, web_address_id: null, capture: null, provenance: 'recorded',
    capture_provenance: null, capture_withheld: null,
    suggested_product: null, suggestion: null, ...over,
  })
  const mountEvidence = (items: WafObservation[], canWrite: boolean) => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    qc.setQueryData(['waf-observations', 'ACME', 'web.acme.example', 50],
                    { items, total: items.length, limit: 100, offset: 0 })
    return renderToString(<QueryClientProvider client={qc}>
      <WafEvidence project="ACME" host="web.acme.example" target={target}
        canWrite={canWrite} />
    </QueryClientProvider>)
  }

  const writer = mountEvidence([
    rec({ id: 1, endpoint: '/api/login', observed_result: 'blocked' }),
    rec({ id: 2, endpoint: '/api/v2/ping' }),
  ], true)
  check('the section is headed Evidence, endpoint by endpoint',
        writer.includes('Evidence') && writer.includes('/api/login'))
  check('a writer gets ONE obvious Add observation action',
        (writer.match(/Add observation/g) ?? []).length === 1, String((writer.match(/Add observation/g) ?? []).length))
  check('rows are collapsed: no author, notes or suggestion until opened',
        !writer.includes('Recorded by') && !writer.includes('No notes on this record.'))
  check('the summary above is not restated here as a conclusion',
        !writer.includes('Reachability'))

  const reader = mountEvidence([rec({ id: 1 })], false)
  check('a reader sees the evidence and no way to write it',
        reader.includes('/api/login') && !reader.includes('Add observation'))

  const empty = mountEvidence([], true)
  check('an empty list says so plainly and still offers the action',
        empty.includes('No evidence recorded for this engagement.')
        && empty.includes('Add observation'))

  // A row expands on click, and nothing is clickable under a server
  // render, so the header is where the absence of a capture has to be
  // legible on its own — which is the point of saying it there.
  const missing = mountEvidence([rec({
    id: 3, source: 'saved_capture', web_address_id: 99,
    provenance: 'capture_deleted', capture_provenance: 'unattributed',
  })], true)
  check('a citation that cannot be checked says CAPTURE MISSING on the row',
        missing.includes('Capture missing'))

  // The server withholds an exchange it cannot confirm as this
  // engagement's. That is NOT the same as a deleted capture, and the row
  // must not say so: "missing" is a claim about somebody else's evidence.
  const withheld = mountEvidence([rec({
    id: 4, source: 'saved_capture', web_address_id: 99,
    provenance: 'capture_deleted', capture_provenance: 'other',
    capture_withheld: 'This record cites an exchange captured by another '
      + 'engagement. It is not shown here; nothing in this record was '
      + 'derived from its response.',
  })], true)
  check('a withheld capture is labelled as withheld, not as missing',
        withheld.includes('Capture not shown here') && !withheld.includes('Capture missing'))
  check('the row never names the other engagement',
        !withheld.includes('other engagement.') && withheld.includes('not shown here'))

  // A suggestion is tentative and never a control: the section offers no
  // way to adopt it, because adopting it is the operator's own edit.
  const suggested = mountEvidence([rec({
    id: 5, capture: { id: 12, url: 'https://web.acme.example/search', method: 'GET',
                      status_code: 403 },
    capture_provenance: 'own', provenance: 'capture',
    suggested_product: 'Example Edge', suggestion: 'Suggested, not recorded.',
  })], false)
  check('a reader gets no way to adopt a suggestion either',
        !suggested.includes('Add observation'))
}


// ------------------------------------------------------------- recorder
//
// The recorder is the one dialog in the product that drives a live browser
// on a client's host, and its mistakes are expensive: a warning chip that
// appears on an account that verifies normally teaches people to ignore
// it, and a "Save as" field in the dialog is what the operator asked to
// have removed. These are textual checks on the markup — the state
// machine itself is tested in logic.test.ts — because the things worth
// pinning here are what the operator is SHOWN.
console.log('\n== the recorder and the TLS state it shows ==')
{
  const account = (o: Partial<TestAccount>): TestAccount => ({
    id: 1, label: 'ACME test user', origin: 'https://app.acme.example',
    kind: 'signin', state: 'unrecorded', state_detail: null, checked_at: null,
    retired_at: null, target_id: null, recorded: false, repeatable: true,
    secrets: [], session: null, created_at: '2026-01-01T00:00:00Z', ...o,
  } as TestAccount)

  // The view reads `canWrite`/`isAdmin` from AuthProvider. Seeded, not
  // fetched: `setup-required` is answered first (the provider asks it
  // before `me`), so the whole tree resolves from the cache.
  const mountAccounts = (accounts: TestAccount[]) => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    qc.setQueryData(['setup-required', 0], { setup_required: false })
    qc.setQueryData(['me', 0], {
      user: { id: 1, username: 'tester', is_site_admin: false },
      projects: { ACME: 'admin' },
    })
    qc.setQueryData(['test-accounts', 'ACME'], accounts)
    return renderToString(<QueryClientProvider client={qc}>
      <AuthProvider>
        <TestAccountsView project="ACME" />
      </AuthProvider>
    </QueryClientProvider>)
  }

  const normal = mountAccounts([account({ id: 1 })])
  check('an existing account has a Recordings control even without a native trace', normal.includes('>Recordings</button>'))
  const traceOnly = mountAccounts([account({ has_trace: true, recorded: true, repeatable: false,
    readiness: 'trace_only', validation: 'none', can_renew: false })])
  const legacyFlow = mountAccounts([account({ recorded: true, repeatable: true })])
  const renewButton = (html: string) => html.match(/<button[^>]*>Renew<\/button>/)?.[0] ?? ''
  check('a native trace alone does not make the account renewable',
    traceOnly.includes('Trace only') && / disabled(?:=|\s)/.test(renewButton(traceOnly)))
  check('a legacy reusable sign-in still has Renew without a native trace',
    !!renewButton(legacyFlow) && !/ disabled(?:=|\s)/.test(renewButton(legacyFlow)))
  check('an account without the field is shown as verifying normally',
        normal.includes('normal verification'))
  check('and gets no TLS warning at all',
        !normal.includes('TLS checks off'))

  const off = mountAccounts([account({
    id: 2, allow_invalid_tls: true, label: 'ACME staging admin' })])
  check('an account that accepts any certificate says so on its row',
        off.includes('TLS checks off'))
  check('the switch is there to turn it back off',
        off.includes('MuiSwitch'))
  check('one account’s setting does not spread to the list header',
        (off.match(/TLS checks off/g) ?? []).length === 1)

  const retired = mountAccounts([account({
    id: 3, allow_invalid_tls: true, retired_at: '2026-02-01T00:00:00Z' })])
  check('a retired account still REPORTS its setting, it just cannot change it',
        retired.includes('TLS checks off') && retired.includes('Mui-disabled'))
  // Scoped to the switch itself: the table has other disabled controls
  // (toolbar buttons on a short list), so a bare search for `Mui-disabled`
  // over the whole table answers a question nobody asked.
  // The element, not the class list: MUI puts `disabled` on the input it
  // renders inside the switch, and the stylesheet also contains class names
  // beginning `MuiSwitch-root`.
  const switchDisabled = (html: string) =>
    (html.match(/<input[^>]*MuiSwitch-input[^>]*>/g) ?? []).some((m) => /\sdisabled(=|\s|>)/.test(m))
  check('a normal account’s switch is live', !switchDisabled(normal))
  check('a retired account’s switch is not', switchDisabled(retired))


  // The dialog's first step, as rendered: origin, purpose, a name, and the
  // TLS opt-in OFF with the warning available but not shouted.
  //
  // Without a DOM, MUI's Dialog renders only its stylesheet: the content
  // goes through a portal that needs `document`. `disablePortal` is a
  // Modal prop and reaches it through Dialog's root slot, so the dialog's
  // own content is rendered in place -- same component, same props, only
  // the portal removed.
  const dialog = (props: Partial<Parameters<typeof RecorderDialog>[0]>) => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    return renderToString(<QueryClientProvider client={qc}>
      {/* `{...props}` comes FIRST: a spread after a literal prop sets it
          to `undefined` when the caller omits it, and an undefined
          `disablePortal` puts the portal back and renders a stylesheet
          with no dialog in it. */}
      <RecorderDialog {...props} project="ACME" open onClose={() => {}}
        onSaved={() => {}}
        slotProps={{ root: { disablePortal: true, disableEnforceFocus: true,
                             disableAutoFocus: true } }} />
    </QueryClientProvider>)
  }
  const form = dialog({})
  check('step one asks for the application, not for a screenshot',
        form.includes('Application origin'))
  check('the purpose is a choice between signing up and signing in',
        form.includes('Sign up') && form.includes('Sign in'))
  check('a name for the account is asked for up front',
        form.includes('Account name'))
  check('the TLS opt-in is there, off, with the specific warning beside it',
        form.includes('Accept an invalid TLS certificate')
        && form.includes('Leave it off')
        && !form.includes(TLS_WARNING))
  check('and there is no "Save as", "Mark" or manual typing anywhere',
        !form.includes('Save as') && !form.includes('Mark authenticated')
        && !form.includes('Type into the page') && !form.includes('Mint and fill'))
  check('the browser is opened by one button',
        form.includes('Open browser'))

  const forAccount = dialog({ account: account({ id: 9, allow_invalid_tls: true }) })
  check('recording a sign-in for an account fixes its origin',
        forAccount.split(/["<>]/).some((part) => part === 'https://app.acme.example'))
  check('and shows that account’s TLS setting as a statement, not a choice',
        forAccount.includes('TLS checks off')
        && forAccount.includes('change it from its row below'))
  check('an account that verifies normally shows no TLS chip here either',
        !dialog({ account: account({ id: 10 }) }).includes('TLS checks off'))

  // The panel before a viewer exists says why, and names a missing
  // desktop socket as the contract gap rather than showing a picture that
  // is not there.
  const placeholder = renderToString(
    <DesktopPlaceholder button={{ label: 'Open desktop', onClick: () => {} }}>
      The desktop is opened in its own window of the dialog.
    </DesktopPlaceholder>)
  check('the placeholder offers the desktop and says what it is for',
        placeholder.includes('Open desktop')
        && placeholder.includes('its own window of the dialog'))
}

// ---------------------------------------------------------------
// Inline triage (#542): the control every Vulns expansion carries.
{
  const tq = new QueryClient()
  const tb = (rows: Array<{ id: number; triage?: string | null }>,
              canWrite: boolean, group = false) => renderToString(
    <QueryClientProvider client={tq}>
      <TriageButtons rows={rows} canWrite={canWrite} group={group} />
    </QueryClientProvider>)
  const one = tb([{ id: 1, triage: 'true_positive' }], true)
  check('a row shows its verdict and offers TP, FP and clear',
        one.includes('True positive') && one.includes('>TP<')
        && one.includes('>FP<') && one.includes('>Clear<'))
  check('the current verdict is the pressed one',
        /aria-label="True positive"[^>]*aria-pressed="true"|aria-pressed="true"[^>]*aria-label="True positive"/.test(one))
  const ro = tb([{ id: 1, triage: 'false_positive' }], false)
  check('a read-only account sees the verdict and no buttons',
        ro.includes('False positive') && !ro.includes('>TP<'))
  const mixed = tb([{ id: 1, triage: 'true_positive' },
                    { id: 2, triage: 'false_positive' },
                    { id: 3, triage: null }], true, true)
  check('a group whose members disagree says Mixed',
        mixed.includes('Mixed'))
  check('and each button says how many it would change',
        mixed.includes('aria-label="True positive (2)"')
        && mixed.includes('aria-label="False positive (2)"')
        && mixed.includes('aria-label="Clear the verdict (2)"'), mixed.slice(0, 0))

  // The secrets panel puts it on the group rows too.
  window.location.pathname = '/projects/ACME/vulns'
  window.location.search = '?tab=secrets'
  const sq = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  sq.setQueryData(['setup-required', 0], { setup_required: false })
  sq.setQueryData(['me', 0], { user: { username: 'researcher' }, projects: { ACME: 'user' } })
  const secret = (o: Partial<SecretRow>): SecretRow => ({
    vuln_id: 1, secret: 'placeholder-value', detector: 'Generic',
    asset_url: 'https://app.acme.example/main.js', path: null, line: 1,
    host: 'app.acme.example', project_code: 'ACME', severity: 'high',
    triage: 'needs_investigating', title: 'Generic secret', poc_state: 'none',
    poc_detail: null, poc_id: null, poc_requested: false, validation: 'valid',
    ...o })
  sq.setQueryData(['secrets', 'ACME', {}], [
    secret({ vuln_id: 1, triage: 'true_positive' }),
    secret({ vuln_id: 2, triage: 'true_positive' }),
  ])
  const panel = renderToString(<QueryClientProvider client={sq}><AuthProvider>
    <SecretsPanel project="ACME" onFinding={() => {}} />
  </AuthProvider></QueryClientProvider>)
  check('the secrets panel has a Triage column', panel.includes('>Triage<'))
  check('and a host row carries its secrets\' shared verdict',
        panel.includes('app.acme.example') && panel.includes('True positive'))
  check('the live column still shows beside it', panel.includes('1 live') || panel.includes('2 live'))
}


// Ghost routing, optimistic (#546). A change in flight is what the row
// shows — the mode, the Parallel ceiling and a kind limit — while the
// server's routing underneath still says otherwise. The requests here
// never answer, which is exactly the moment being rendered.
{
  const served: GhostRouting = {
    mode: 'mesh', current_primary: null, current_primary_name: null,
    eligible: 1, unassigned_tasks: 0, running_tasks: 0, completed_last_hour: 0,
    max_parallel: 0, scan_countries: [], kind_limits: { katana: 3 },
    geoip_available: false,
  }
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  qc.setQueryData(['setup-required', 0], { setup_required: false })
  qc.setQueryData(['me', 0], { user: { username: 'operator' }, projects: { ACME: 'admin' } })
  const row = () => renderToString(<QueryClientProvider client={qc}><AuthProvider>
    <Routing project="ACME" routing={served} />
  </AuthProvider></QueryClientProvider>)
  const before = row()
  check('routing: renders the server mode with nothing in flight',
        before.includes('>Mesh<') && !before.includes('By region')
        && before.includes('katana ≤ 3/ghost'))
  const never = () => new Promise<never>(() => {})
  void optimisticStore.run({ key: 'routing:ACME:mode', next: 'geo',
    label: 'set routing to By region', send: never, timeoutMs: 0 })
  void optimisticStore.run({ key: 'routing:ACME:kind:nuclei_dast', next: 2,
    label: 'limit nuclei_dast to 2 per ghost', send: never, timeoutMs: 0 })
  void optimisticStore.run({ key: 'routing:ACME:kind:katana', next: 0,
    label: 'remove the katana limit', send: never, timeoutMs: 0 })
  const during = row()
  check('routing: an in-flight mode change shows at once',
        during.includes('By region') && !during.includes('>Mesh<'))
  check('routing: a new kind limit shows as a chip before the server answers',
        during.includes('nuclei_dast ≤ 2/ghost'))
  check('routing: a removed kind limit disappears before the server answers',
        !during.includes('katana ≤ 3/ghost'))
}

{
  const cloud = (over: Partial<AutoscaleCloud>): AutoscaleCloud => ({
    provider: 'aws', name: 'AWS', scope: 'project', configured: true, usable: true,
    enabled: true, note: null, share: 0, cap: null, regions: [], region: 'us-east-1',
    instance_type: 't3.small', own_instance_type: null, account_cap: 10, account_live: 0,
    actual: 0, target: 0, draining: 0, launching: false, by_hand: 0, blocked: null,
    behind: null, waiting: false, retry_at: null, usd_per_hour: 0.0209, ...over,
  })
  const names = { aws: 'AWS', digitalocean: 'DigitalOcean', gcp: 'Google Cloud', azure: 'Azure' }
  const policy = (list: Partial<AutoscaleCloud>[], over: Partial<AutoscalePolicy> = {}) => ({
    source: 'project', site_default: false, separate_fleets: 0, enabled: true, mode: 'manual',
    min: 1, max: 6, hours: 4, recycle_stale: true, size: 3, server_url_problem: null,
    warning: null, prices: { as_of: '2026-12-26', reference: {}, note: '' }, decisions: [],
    clouds: list.map((c) => cloud({ name: names[c.provider ?? 'aws'], ...c })), ...over,
  }) as AutoscalePolicy
  const show = (p: AutoscalePolicy, d = draftOf(p), onTry?: () => void) => renderToString(
    <QueryClientProvider client={new QueryClient()}>
      <PolicyPanel policy={p} draft={d} dirty={false} site={false} canEdit open busy={false}
        onOpen={() => {}} onChange={() => {}} onReset={() => {}} onSave={() => {}}
        onDrop={() => {}} onTry={onTry} />
    </QueryClientProvider>).replace(/<!-- -->/g, '')
  const sliders = (m: string) => m.split('role="slider"').length - 1

  const two = policy([
    { provider: 'aws', share: 50, actual: 2, target: 2 },
    { provider: 'digitalocean', share: 50, actual: 1, target: 1 }])
  const m = show(two)
  check('split: two clouds have one labelled marker', sliders(m) === 1
    && m.includes('aria-label="Split between AWS and DigitalOcean"')
    && m.includes('aria-valuetext="AWS 50%, DigitalOcean 50%"'))
  check('split: whole Ghosts are explained', m.includes('at 3 Ghosts: AWS 2, DigitalOcean 1'))
  check('split: target and actual, and the estimate, are shown',
    m.includes('2 running, target 2') && m.includes('about $0.021/h each'))
  const one = show(policy([{ provider: 'aws', share: 100, actual: 3 }]))
  check('split: one cloud has no marker and 100%', sliders(one) === 0
    && one.includes('data-share="aws:100"'))
  const four = show(policy([{ provider: 'aws', share: 40 }, { provider: 'digitalocean', share: 30 },
    { provider: 'gcp', share: 0 }, { provider: 'azure', share: 30 }]))
  check('split: four clouds have three markers', sliders(four) === 3)
  const auto = show(policy([{ provider: 'aws', actual: 3, target: null },
    { provider: 'digitalocean', actual: 1, target: null }], { mode: 'auto', size: 4 }))
  check('automatic: the bar is read only and shows where Ghosts are', sliders(auto) === 0
    && auto.includes('data-share="aws:75"') && auto.includes('data-share="digitalocean:25"'))
  check('a cloud that is behind says why', show(policy([
    { provider: 'aws', share: 100, actual: 0, target: 1, behind: 'no address room' }]))
    .includes('Behind: no address room'))

  const held = policy([{ provider: 'aws', share: 100, blocked: 'backing off', waiting: true,
    retry_at: '2026-12-26T12:00:00Z' }])
  check('a cloud that waits after a failure can be tried now',
    show(held, draftOf(held), () => {}).includes('aria-label="Try AWS now"'))
  check('...but not by somebody who may not, or a cloud that is only full',
    !show(held).includes('Try now') && !show(policy([{ provider: 'aws', share: 100,
      blocked: 'no address room' }]), undefined, () => {}).includes('Try now'))

  const added = policy([{ provider: 'aws', share: 100 },
    { provider: 'digitalocean', enabled: false, note: 'available, not enabled' }])
  check('an account added later is offered, not used',
    show(added).includes('available, not enabled') && draftOf(added).shares.digitalocean === undefined)
  const on = toggleCloud(added, draftOf(added), 'digitalocean', true)
  check('enabling it splits evenly', on.shares.aws === 50 && on.shares.digitalocean === 50)
  const fresh = policy([{ provider: 'aws', enabled: false }, { provider: 'gcp', enabled: false },
    { provider: 'azure', enabled: false, usable: false }], { enabled: false, mode: 'auto' })
  const proposed = toggleAll(fresh, draftOf(fresh), true)
  check('turning autoscaling on proposes every usable cloud',
    bodyOf(fresh, proposed).clouds?.filter((c) => c.enabled).map((c) => c.provider).join() === 'aws,gcp')
  check('...and refuses to save with none', !!problemsOf(fresh, {
    ...draftOf(fresh), enabled: true }).clouds)
  check('an empty maximum is no maximum, not zero',
    bodyOf(two, { ...draftOf(two), max: '' }).max === null
    && !problemsOf(two, { ...draftOf(two), max: '' }).max
    && !!problemsOf(two, { ...draftOf(two), max: '1' }).max)
}

{
  const calls = (n: number) => renderToString(<TurnBlock t={{ role: 'agent', text: 'done', steps:
    Array.from({ length: n }, (_, i) => ({ kind: 'tool', text: '', tool: `call_${i}`, args: {},
      result: i === 0 ? '{"error": "no"}' : '{"ok": true}' })) }} />)
  const many = calls(60)
  check('a turn of 60 tool calls shows the last 8 and offers the rest',
    (many.match(/call_\d+/g) ?? []).length === 8 && many.includes('call_59')
    && many.includes('Show 52 earlier tool calls (1 failed)'))
  check('...and a short one shows them all',
    (calls(8).match(/call_\d+/g) ?? []).length === 8 && !calls(8).includes('earlier'))
}

console.log('\n== a saved light theme ==')
{
  // As on a page load: every module above was loaded under the default theme.
  const before = { ...neon }
  Object.assign(globalThis, { document: {
    documentElement: { dataset: {}, style: { setProperty() {} } }, body: { style: {} } } })
  applyPalette('githublight')
  const light = renderToString(
    <TableGrid rows={rows} columns={columns} columnVisibility={{}} sort={[]} onSort={() => {}}
      density="compact" selectable rowSelection={{}} onRowSelectionChange={() => {}}
      empty={<EmptyRows />} />)
  check('a table is drawn in its header, text and accent colors',
    light.includes(`background-color:${neon.bgDeep}`) && light.includes(`color:${neon.text}`)
    && light.includes(`color:${neon.cyan}`))
  check('...and in none of the default theme\'s',
    ![before.bgDeep, before.text, before.cyan].some((c) => light.includes(c)))
  check('status colors follow it too', SEVERITY_COLOR.critical !== before.red
    && Object.values(SEVERITY_COLOR).includes(neon.red))
}

console.log(`\n${'='.repeat(56)}\n  ${pass} passed, ${fail} failed\n${'='.repeat(56)}`)
process.exit(fail ? 1 : 0)
