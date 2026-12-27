import { useCallback, useEffect, useState } from 'react'

/**
 * The URL is the app's state, not a side effect of it.
 *
 * Two things follow from that, and both were bugs before:
 *
 * **Changing the theme stopped sending you back to Targets.** Switching
 * palettes remounts the tree (see lib/appearance.tsx — `alpha()` cannot
 * take a CSS variable, so the values are recomputed on render), which
 * reset the view held in `useState`. Reading the view from the location
 * instead means a remount re-derives exactly where you were.
 *
 * **A page became a thing you can paste to someone.** `/projects/ACME/
 * targets/web01.corp.example/services/tcp/443` opens that service, and the
 * same URL handed to curl returns the JSON for it — the server
 * redirects non-browser clients to `/api/…` of the same path.
 *
 * Hand-rolled rather than react-router: the shape below is the whole
 * route table, and the History API is three calls. A router would be a
 * dependency and a restructure of App for no behaviour that is missing.
 */

export interface Route {
  /** Which left-nav view is showing. */
  view: View
  /** Project code, or null for "All projects". */
  project: string | null
  /** A target to open the host modal on. */
  host?: string
  /** Target Intel selection on top of a scoped host dialog. */
  intelTarget?: number
  intelFile?: number
  intelLine?: number
  /** Selection in the standalone Intel library, independent of host dialogs. */
  intelBrowse?: { target: number; folder?: string; file?: number; document?: string; line?: number }
  /** A service to open, when the path names one. */
  protocol?: string
  port?: number
  /** A finding to open on top of whatever view is showing.
   *
   *  A QUERY parameter where `host` is a path segment, and the split
   *  is not arbitrary. The path names an ASSET -- a host, and under
   *  it a service -- which is a thing this engagement owns a record
   *  of and which the server will redirect a non-browser client to
   *  the JSON for. A finding is not an asset: it is something open
   *  ON TOP of a view, it can be opened from several of them, and
   *  `parts[3]` of a scoped path already means "host" for every view
   *  there is. Spending that slot on a second meaning would make
   *  `/projects/ACME/vulns/1234` ambiguous with a host called 1234.
   *
   *  Presence is the whole signal. There is deliberately no
   *  `modal=true` beside it: a flag saying a modal is open, separate
   *  from the thing it is open on, is a second copy of one fact and
   *  the two can disagree -- `modal=true` with nothing to show is a
   *  state that cannot render. */
  finding?: number
  /** Which tab a view is showing.
   *
   *  A query parameter, not a path segment: the path names an asset and
   *  a tab is not one — it is a reading of the same data. Every view
   *  that has tabs validates its own set (see `useTab` in this file),
   *  so a URL naming a tab that no longer exists lands on the default
   *  rather than on an empty pane. */
  tab?: string
  /** A table row expanded for detail. The value is the row's identity,
   *  which differs by table: a hostname in the vulns rollups, a numeric
   *  id in C2. The view that rendered the row knows what it means; this
   *  only carries it. */
  expand?: string
  /** A web exchange opened for reading, by its id. The same shape as
   *  `finding` — presence is the whole signal — and the same reason: an
   *  exchange is something open ON TOP of the web view, not an asset the
   *  path names. */
  packet?: number
  /** A web exchange handed to the editor, by its id. Kept separate from
   *  `packet` rather than shared with it: the two dialogs are never up
   *  at once (opening one closes the other), and a single key would make
   *  "which is open" a question the URL could not answer. */
  replay?: number
  /** The standing-orders dialog is open. A bare flag rather than an id
   *  because the dialog has no object to name — it IS the thing that is
   *  open, and presence is the whole signal. */
  orders?: boolean
  /** A proof of concept opened for reading, by its id. The same shape
   *  as `finding` — presence is the whole signal — and the same reason:
   *  a proof is something open ON TOP of the vulns grid, not an asset
   *  the path names. The chip that opens it knows the finding's title
   *  for the header; a pasted link does not, so the modal fetches the
   *  proof itself and falls back to its own title. */
  poc?: number
  /** A stored credential whose SOURCE is open (the secrets panel's
   *  source modal), by the finding id it belongs to. Its own key rather
   *  than `finding`: the two windows show different things about the
   *  same record -- the finding's detail versus the file the value sits
   *  in -- and a link has to say which one it meant. */
  secret?: number
  /** Column filters on the table a view is showing, as the API's wire
   *  JSON (`[{field, op, value}]`), and how they combine. In the bar so
   *  a pasted link lands on the same NARROWED list, not merely the same
   *  tab -- "these 12 open criticals" is the thing being shared. Only
   *  tables that opt in (`useServerTable(..., {url: true})`) read or
   *  write it; one table owns it at a time because a view shows one. */
  filter?: string
  /** `or` when the filters combine with OR; absent means AND. */
  logic?: 'or'
  /** Which section a settings screen has selected. The value is the
   *  section's key; the screen validates it against its own list, so a
   *  stale or hand-typed value lands on the first section rather than
   *  an empty pane. */
  section?: string
  /** The report editor and its selected pane, on the Reports page. */
  report?: number
  pane?: string
  /** The file open in a repository's browser, and the line to show. Only
   *  on the Repositories page, where `expand` names the repository. */
  repoFile?: string
  repoLine?: number
  /** A Ghost whose own-box terminal is open, by agent id. The same shape
   *  as `finding` — presence is the whole signal — and the same reason: a
   *  terminal is something open ON TOP of the Ghosts view, not an asset
   *  the path names. Carrying it here is what makes an open terminal a
   *  URL you can hand to someone: the link lands on the Ghosts page with
   *  the terminal already opening on that Ghost. */
  shell?: number
  /** A target whose JAILED terminal is open, by target id. The same shape
   *  as `shell` — presence is the whole signal — but on the Targets view:
   *  a terminal confined to this one host, opened ON TOP of the grid. A
   *  link carrying it lands on Targets with the terminal opening on that
   *  host, so an open jailed session is a URL you can hand to someone. */
  jail?: number
  /** Which session the open terminal is showing, by session id. A jailed
   *  target has a history of sessions (anyone can open a new one or read an
   *  old one), so the terminal needs to say WHICH — and carrying it here is
   *  what lets a pasted link reopen the exact session a teammate was on,
   *  not just the host. Absent means "the newest / a fresh one". */
  session?: number
  /** The agentic testing session open on AI -> Sessions, by id. Not
   *  `session`: that key is a shell in the terminal, a different record.
   *  Also what the launch icon on Targets and Services lands on, opened
   *  or newly started: it carries the id here and Sessions opens that one
   *  rather than the list. */
  agenticSession?: number
  /** The task open on AI -> Tasks, by id. */
  aitask?: number
  /** Whose session an open AI task shows: a job id, or `oversight`. */
  agent?: string
}

/**
 * Every view there is. This is the route table AND the key set of
 * App's `body` map, which is typed `Record<View, ReactNode>` — so a
 * view added to one and not the other does not compile.
 *
 * That coupling is the point. These were two hand-written lists that
 * agreed by memory, and they stopped agreeing: `ghost-debug` shipped
 * in App without being added here, so `parse` did not recognise it,
 * fell through to the default, and reloading `/projects/X/ghost-debug`
 * silently landed you on Targets. The page worked perfectly — it just
 * could not be reloaded, bookmarked or pasted to anyone. Nothing
 * errored, so nothing said so.
 */
export const GLOBAL_VIEWS = ['projects', 'config', 'users', 'profile',
                             'health',
                             // Everything waiting for a person, across every
                             // project, so the sidebar's count and the page
                             // agree.
                             'approvals'] as const

/** Views that live under a project.
 *
 *  `settings` is the project's own configuration — its name, client and
 *  scope lists. Deliberately not called `config`, which is the SITE
 *  screen and is global: `/projects/ACME/config` would read as a
 *  per-project copy of the deployment settings, and `/config` is already
 *  that page. */
export const SCOPED_VIEWS = ['overview', 'skills', 'tools', 'targets', 'intel', 'services', 'web', 'software', 'repositories', 'vulns',
                             // The exploration coverage ledger: which
                             // in-scope hosts have been looked at. Scoped,
                             // because the denominator is one engagement's
                             // scope document.
                             'coverage',
                             // AI -> Lineage, the exploration graph: the goal ->
                             // intent -> fact -> finding steps and how they
                             // link. Scoped, beside its coverage summary.
                             'lineage',
                             // The agent's missions on this project.
                             'aitasks',
                             // Agentic testing sessions.
                             'sessions',
                             // The rules that hold or refuse the agent's calls.
                             'approval-rules',
                             'credentials', 'reports', 'ghosts',
                             'ghost-debug', 'import', 'settings',
                             // Shell sessions a Ghost caught. Scoped,
                             // like everything else an engagement owns.
                             'c2',
                             // Everything that happened, newest first.
                             'timeline',
                             // Deleted targets, findings and reports.
                             'trash',
                             // The agent's conversations filling a page.
                             // Not in the nav: it is reached from the
                             // panel's pop-out, which opens it in a window
                             // of its own. It is a route because a window
                             // needs a URL, and because being one means
                             // the window survives a refresh.
                             'agent'] as const

export type GlobalView = (typeof GLOBAL_VIEWS)[number]
export type ScopedView = (typeof SCOPED_VIEWS)[number]
export type View = GlobalView | ScopedView

const GLOBAL: ReadonlySet<string> = new Set(GLOBAL_VIEWS)
const SCOPED: ReadonlySet<string> = new Set(SCOPED_VIEWS)

function asView(s: string): View | null {
  return GLOBAL.has(s) || SCOPED.has(s) ? (s as View) : null
}

/** Where a bare `/` lands. The project list, not targets-across-
 *  everything: with no project chosen, "which engagement" is the
 *  question, and a grid of 4,600 hosts from nine clients is not an
 *  answer to it. */
export const ROOT_VIEW = 'projects'

/** Where `/projects/ACME` lands — a project's own default view. */
export const DEFAULT_VIEW = 'targets'

function clean(s: string): string {
  return decodeURIComponent(s || '').trim()
}

/**
 * `/projects/ACME/targets/web01/services/tcp/443` ->
 * `{view:'targets', project:'ACME', host:'web01', protocol:'tcp', port:443}`
 *
 * Unrecognised paths fall back to the default rather than erroring: a URL
 * is something people edit by hand, and a typo should land you somewhere
 * usable.
 */
export function parse(pathname: string, search?: string): Route {
  const r: Route & { pathFinding?: number } = parsePath(pathname)
  const q = new URLSearchParams(search ?? currentSearch())
  const intelTarget = Number(q.get('intelTarget'))
  if (r.host && Number.isSafeInteger(intelTarget) && intelTarget > 0) {
    r.intelTarget = intelTarget
    const file = Number(q.get('intelFile'))
    const line = Number(q.get('intelLine'))
    if (Number.isSafeInteger(file) && file > 0) r.intelFile = file
    if (r.intelFile && Number.isSafeInteger(line) && line > 0) r.intelLine = line
  }
  if (r.view === 'intel' && !r.host) {
    const target = Number(q.get('browseTarget'))
    const file = Number(q.get('browseFile'))
    const line = Number(q.get('browseLine'))
    if (Number.isSafeInteger(target) && target > 0) {
      r.intelBrowse = { target }
      const folder = q.get('browseFolder')
      const document = q.get('browseDocument')
      if (folder) r.intelBrowse.folder = folder
      if (Number.isSafeInteger(file) && file > 0) {
        r.intelBrowse.file = file
        if (Number.isSafeInteger(line) && line > 0) r.intelBrowse.line = line
      } else if (document === 'AGENTS.md' || document === 'README.md') r.intelBrowse.document = document
    }
  }
  const n = Number(q.get('finding'))
  // `Number('')` is 0 and `Number(null)` is 0, so the guard is on the
  // value being a positive integer rather than on the string being
  // present -- `?finding=` and `?finding=nonsense` both mean nothing
  // is open, which is what a hand-edited URL most often means.
  if (Number.isInteger(n) && n > 0) r.finding = n
  else if (r.pathFinding) r.finding = r.pathFinding
  delete r.pathFinding
  // `tab` and `expand` are validated by the view that owns them -- a
  // tab named here that no view renders is a default, not an error --
  // so parse only rejects the empty string, which means nothing.
  const tab = q.get('tab')
  if (tab) r.tab = tab
  const expand = q.get('expand')
  if (expand) r.expand = expand
  // The exchange ids are numbers, so they get the same guard as `finding`
  // rather than a bare presence check: `?packet=` and `?packet=nonsense`
  // both mean nothing is open.
  const packet = Number(q.get('packet'))
  if (Number.isInteger(packet) && packet > 0) r.packet = packet
  const replay = Number(q.get('replay'))
  if (Number.isInteger(replay) && replay > 0) r.replay = replay
  // The proof and the credential-source windows: ids, so the same
  // positive-integer guard as `finding`.
  const poc = Number(q.get('poc'))
  if (Number.isInteger(poc) && poc > 0) r.poc = poc
  const secret = Number(q.get('secret'))
  if (Number.isInteger(secret) && secret > 0) r.secret = secret
  // Filters are validated by the table that reads them (it knows which
  // fields its endpoint accepts); here only "is it JSON at all", so a
  // mangled value means "no filter" rather than an error on load.
  const filter = q.get('filter')
  if (filter && wireFilterOk(filter)) {
    r.filter = filter
    if (q.get('logic') === 'or') r.logic = 'or'
  }
  // `orders` is a bare flag: presence means open, absence means closed.
  // Any value counts — a hand-edited `?orders=whatever` still opens it,
  // which is the least surprising behaviour for a yes/no dialog.
  if (q.get('orders') != null) r.orders = true
  const section = q.get('section')
  if (section) r.section = section
  // An agent id, so the same positive-integer guard as `finding`:
  // `?shell=` and `?shell=nonsense` both mean no terminal is open.
  const shell = Number(q.get('shell'))
  if (Number.isInteger(shell) && shell > 0) r.shell = shell
  // A target id and a session id, same positive-integer guard as `shell`:
  // `?jail=` / `?jail=nonsense` mean no jailed terminal is open, and a
  // `?session=` without a `?jail=` is meaningless and ignored on read.
  const jail = Number(q.get('jail'))
  if (Number.isInteger(jail) && jail > 0) r.jail = jail
  const sessionId = Number(q.get('session'))
  if (Number.isInteger(sessionId) && sessionId > 0) r.session = sessionId
  if (r.view === 'repositories' && r.expand) {
    const file = q.get('repoFile')
    const line = Number(q.get('repoLine'))
    if (file) r.repoFile = file
    if (file && Number.isSafeInteger(line) && line > 0) r.repoLine = line
  }
  // Each belongs to one page, so it does not outlive leaving it.
  const agenticSession = Number(q.get('agenticSession'))
  if (r.view === 'sessions' && Number.isSafeInteger(agenticSession)
      && agenticSession > 0) r.agenticSession = agenticSession
  const aitask = Number(q.get('aitask'))
  if (r.view === 'aitasks' && Number.isSafeInteger(aitask) && aitask > 0) {
    r.aitask = aitask
    const agent = q.get('agent')
    if (agent && /^(oversight|[1-9]\d{0,14})$/.test(agent)) r.agent = agent
  }
  if (r.view === 'reports') {
    const report = Number(q.get('report'))
    if (Number.isInteger(report) && report > 0) {
      r.report = report
      r.pane = q.get('pane') || undefined
    }
  }
  return r
}


function parsePath(pathname: string): Route {
  const parts = pathname.split('/').map(clean).filter(Boolean)
  if (parts.length === 0) return { view: ROOT_VIEW, project: null }

  if (parts[0] === 'projects') {
    // /projects              -> the project list
    if (parts.length === 1) return { view: 'projects', project: null }

    const project = parts[1].toUpperCase()
    // /projects/ACME         -> that project's targets
    if (parts.length === 2) return { view: DEFAULT_VIEW, project }

    const view = asView(parts[2].toLowerCase())
    if (view === null) return { view: DEFAULT_VIEW, project }
    return scopedRest({ view, project }, parts.slice(3))
  }

  // /config, /users, /profile — no project involved. And /targets and
  // friends without a project, which means "all projects".
  const view = asView(parts[0].toLowerCase())
  if (view !== null) return { view, project: null }

  // `/ACME/vulns/1234` -- the project code where `projects/ACME` goes.
  // Not a form this app ever writes, but one people (and agents writing
  // links into chat) type, and it reached the sign-in `next=` as exactly
  // that: the gate preserved it faithfully, this function did not
  // recognise it, and the reader landed on the project list of whatever
  // engagement they had last opened. Read as the canonical scoped path
  // and rewritten to it on arrival (see `isAlias`).
  if (parts.length >= 2 && CODE_OK.test(parts[0])) {
    const scoped = asView(parts[1].toLowerCase())
    if (scoped !== null && SCOPED.has(scoped)) {
      return scopedRest({ view: scoped, project: parts[0].toUpperCase() },
                        parts.slice(2))
    }
  }
  return { view: ROOT_VIEW, project: null }
}

/** What a project code can look like in a path. Deliberately loose --
 *  the server is the authority on which codes exist -- but enough to
 *  keep `/favicon.ico/x` from being read as a project. */
const CODE_OK = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/

/** The segments after `/projects/ACME/<view>`. */
function scopedRest(out: Route & { pathFinding?: number }, rest: string[]): Route {
  if (rest.length === 0) return out
  // `/projects/ACME/vulns/1234` is a FINDING, not a host called 1234.
  // The note on `finding` above explains why the canonical form is a
  // query parameter; this accepts the path form people actually write
  // and `build` turns it back into `?finding=`. Only all-digit, only on
  // the vulns view, and only with nothing after it: a target named by a
  // bare integer is not a hostname anything resolves, and every other
  // view keeps `parts[3]` meaning "host".
  if (out.view === 'vulns' && rest.length === 1 && /^\d+$/.test(rest[0])) {
    const n = Number(rest[0])
    if (Number.isSafeInteger(n) && n > 0) out.pathFinding = n
    return out
  }
  // /projects/ACME/targets/web01.corp.example
  out.host = rest[0].toLowerCase()
  // /projects/ACME/targets/web01.corp.example/services/tcp/443
  if (rest.length >= 4 && rest[1].toLowerCase() === 'services') {
    out.protocol = rest[2].toLowerCase()
    const port = Number(rest[3])
    if (Number.isFinite(port)) out.port = port
  }
  return out
}

/** Is this address a form `parse` accepts but `build` never writes?
 *
 *  App rewrites the bar to the canonical form on arrival, so what is
 *  shared onward from there is the URL the rest of the app agrees on. */
export function isAlias(pathname: string): boolean {
  const parts = pathname.split('/').map(clean).filter(Boolean)
  if (parts.length === 0) return false
  if (parts[0] !== 'projects') {
    return asView(parts[0].toLowerCase()) === null
      && parsePath(pathname).project !== null
  }
  return parts.length === 4 && parts[2].toLowerCase() === 'vulns'
    && /^\d+$/.test(parts[3])
}

/** Is this a filter value the bar may carry? A JSON array of objects
 *  each naming a field -- the shape `filtering.py` reads. Anything else
 *  is dropped on read rather than sent to the API to be refused. */
export function wireFilterOk(raw: string): boolean {
  try {
    const v: unknown = JSON.parse(raw)
    return Array.isArray(v) && v.length > 0 && v.every((i) =>
      !!i && typeof i === 'object' && typeof (i as { field?: unknown }).field === 'string')
  } catch {
    return false
  }
}

/** The inverse. Kept next to `parse` so the two cannot drift apart. */
export function build(r: Route, base?: string): string {
  // A global view never sits under a project. Site Config, Users and
  // Profile describe the deployment or the person, not the engagement,
  // so `/projects/ACME/config` was a URL that said otherwise — it
  // reads as a per-project setting and shares as one.
  //
  // The query rides along here too. This branch used to return the bare
  // path, which silently dropped `?section=` on Site Config: `replace`
  // then saw the URL unchanged, announced nothing, and the Section
  // dropdown did nothing at all. Every global view and every scoped view
  // under "All projects" takes this branch, so any `?tab=` or
  // `?expand=` on them was being thrown away the same way.
  if (!r.project || GLOBAL.has(r.view)) {
    return (GLOBAL.has(r.view) || SCOPED.has(r.view) ? `/${r.view}` : '/') + query(r, base)
  }
  const bits = ['projects', r.project, r.view]
  if (r.host) {
    bits.push(r.host)
    if (r.protocol && r.port != null) {
      bits.push('services', r.protocol, String(r.port))
    }
  }
  return '/' + bits.map(encodeURIComponent).join('/') + query(r, base)
}


/** The address bar's query, or nothing when there is no address bar.
 *
 *  `parse` and `build` are pure functions over a URL and the logic
 *  tests exercise them in node, where `window` does not exist. A bare
 *  `window.location.search` as a default argument is evaluated at call
 *  time and threw there -- which is the test doing its job, since the
 *  same expression would throw in any non-browser caller. */
function currentSearch(): string {
  return typeof window === 'undefined' ? '' : window.location.search
}


/** The query half of `build`, kept beside it for the same reason.
 *
 *  `base` is the query the keys this module does not own are carried
 *  over FROM -- the address bar unless told otherwise. `consumeNext`
 *  tells it otherwise: the bar there is the sign-in page's
 *  `?next=...`, and building the destination on top of it carried
 *  `next` along into the app, where it rode on every later URL. */
function query(r: Route, base?: string): string {
  const q = new URLSearchParams(base ?? currentSearch())
  // Only the keys this module owns are touched. Anything else in the
  // bar belongs to somebody else -- `next` on the sign-in detour, for
  // one -- and dropping it here would break them silently.
  if (r.finding) q.set('finding', String(r.finding))
  else q.delete('finding')
  for (const key of ['intelTarget', 'intelFile', 'intelLine'] as const) {
    if (r.host && r.intelTarget && r[key]) q.set(key, String(r[key]))
    else q.delete(key)
  }
  for (const key of ['target', 'folder', 'file', 'document', 'line'] as const) {
    const value = r.view === 'intel' && !r.host ? r.intelBrowse?.[key] : undefined
    const param = `browse${key[0].toUpperCase()}${key.slice(1)}`
    // Standalone selection uses its own namespace so old modal links remain intact.
    if (value) q.set(param, String(value))
    else q.delete(param)
  }
  if (r.tab) q.set('tab', r.tab)
  else q.delete('tab')
  if (r.expand) q.set('expand', r.expand)
  else q.delete('expand')
  if (r.packet) q.set('packet', String(r.packet))
  else q.delete('packet')
  if (r.replay) q.set('replay', String(r.replay))
  else q.delete('replay')
  if (r.poc) q.set('poc', String(r.poc))
  else q.delete('poc')
  if (r.secret) q.set('secret', String(r.secret))
  else q.delete('secret')
  if (r.filter) {
    q.set('filter', r.filter)
    if (r.logic === 'or') q.set('logic', 'or')
    else q.delete('logic')
  } else {
    q.delete('filter')
    q.delete('logic')
  }
  if (r.orders) q.set('orders', '1')
  else q.delete('orders')
  if (r.section) q.set('section', r.section)
  else q.delete('section')
  if (r.shell) q.set('shell', String(r.shell))
  else q.delete('shell')
  if (r.jail) q.set('jail', String(r.jail))
  else q.delete('jail')
  if (r.session) q.set('session', String(r.session))
  else q.delete('session')
  for (const key of ['repoFile', 'repoLine'] as const) {
    if (r.view === 'repositories' && r.expand && r.repoFile && r[key]) q.set(key, String(r[key]))
    else q.delete(key)
  }
  if (r.view === 'sessions' && r.agenticSession) q.set('agenticSession', String(r.agenticSession))
  else q.delete('agenticSession')
  if (r.view === 'aitasks' && r.aitask) q.set('aitask', String(r.aitask))
  else q.delete('aitask')
  if (r.view === 'aitasks' && r.aitask && r.agent) q.set('agent', r.agent)
  else q.delete('agent')
  if (r.view === 'reports' && r.report) {
    q.set('report', String(r.report))
    if (r.pane) q.set('pane', r.pane)
    else q.delete('pane')
  } else {
    q.delete('report')
    q.delete('pane')
  }
  const out = q.toString()
  return out ? `?${out}` : ''
}


//: Told when the address bar changes, so the app can re-read it.
//:
//: `popstate` fires for Back and Forward and NOT for `pushState`, so
//: anything navigating in code has to say so. Without this the app's
//: idea of the route silently diverged from the bar the moment
//: something pushed: opening a host wrote the URL, the view did not
//: know, and Back then had nothing to go back to as far as it was
//: concerned.
const listeners = new Set<() => void>()

export function onNavigate(fn: () => void): () => void {
  listeners.add(fn)
  return () => { listeners.delete(fn) }
}

function announce(): void {
  for (const fn of listeners) fn()
}

/** Replace the address bar without adding a history entry.
 *
 *  Used for state the user did not navigate to — switching tabs within a
 *  view, say. A back button that walks through every tab click is worse
 *  than one that does not. */
export function replace(r: Route): void {
  const next = build(r)
  if (next !== here()) {
    window.history.replaceState(null, '', next)
    announce()
  }
}

/** Add a history entry, so Back returns here. */
export function push(r: Route): void {
  const next = build(r)
  if (next !== here()) {
    window.history.pushState(null, '', next)
    announce()
  }
}


/** Path and query together: `build` now returns both, so comparing
 *  against the pathname alone would make `?finding=` a no-op. */
function here(): string {
  return window.location.pathname + window.location.search
}


/**
 * Where to go after signing in.
 *
 * The gate redirects an unauthenticated navigation to `/?next=<path>`,
 * so the page someone asked for survives the detour. Validated here as
 * well as on the server: `next` arrives in a URL anyone can craft, and a
 * value like `//evil.example` is a protocol-relative URL that browsers
 * follow off-site. Checking it in one place only is how that becomes a
 * phishing link.
 */
const PATH_OK = /^[A-Za-z0-9\-._~!$&'()*+,;=:@/?#%[\]]+$/

/**
 * Where to go after signing in.
 *
 * The gate redirects an unauthenticated navigation to `/?next=<path>`,
 * so the page someone asked for survives the detour.
 *
 * Validated here as well as on the server, and validated the same way:
 * an ALLOWLIST of what a path may contain, applied after removing the
 * characters a browser discards. The first version of this was a
 * denylist — reject `//`, reject `://` — and five inputs walked through
 * it, including `/<TAB>/evil.example`, which Chrome strips to `//evil.example`
 * and then follows off-site. You cannot enumerate what a browser will
 * normalise; you can enumerate what a path is allowed to look like.
 *
 * Checking on one side only is how this becomes a phishing link, so both
 * sides check and both reject on anything they do not recognise.
 */
export function pendingNext(): string | null {
  const raw = new URLSearchParams(window.location.search).get('next')
  if (!raw) return null
  // Exactly what a browser drops before parsing, so we validate the
  // string it will actually act on.
  const p = raw.replace(/[\t\n\r]/g, '')
  if (!p || !p.startsWith('/') || p.startsWith('//')) return null
  if (!PATH_OK.test(p)) return null
  // Belt and braces: resolved against our own origin it must stay there.
  try {
    const u = new URL(p, window.location.origin)
    if (u.origin !== window.location.origin) return null
  } catch {
    return null
  }
  return p.slice(0, 2048)
}

/** Go to the remembered page and drop `next` from the address bar. */
export function consumeNext(): Route | null {
  const next = pendingNext()
  if (!next) return null
  const url = new URL(next, window.location.origin)
  // A destination captured from a bar that already held a `next` carries it.
  url.searchParams.delete('next')
  let route: Route
  try {
    route = parse(url.pathname, url.search)
  } catch {
    return null   // a bad percent escape; there is nowhere to go
  }
  // Built over the DESTINATION's query, not the bar's. The bar is the
  // sign-in page and its query is `next=` itself; building on top of it
  // kept `next` in the address for the rest of the session -- and the
  // keys the destination carried (`tab`, `finding`, filters) came from
  // `route`, so nothing of theirs was lost, only something added.
  window.history.replaceState(null, '', build(route, url.search))
  // And SAY so. App holds the route in state and re-reads it on this
  // signal; without it the app kept the sign-in page's idea of where it
  // was (the project list, then whatever engagement was remembered)
  // while the bar named the page that had been asked for.
  announce()
  return route
}

/** Once signed in, `next` has no business in the bar. Followed from the
 *  landing page; anywhere else it is left over and only removed. */
export function settleNext(): void {
  const url = new URL(window.location.href)
  if (!url.searchParams.has('next')) return
  if ((url.pathname === '/' || url.pathname === '/projects') && consumeNext()) return
  url.searchParams.delete('next')
  window.history.replaceState(null, '', url.pathname + url.search)
  announce()
}

/** The next nav view in the same engagement. Choosing another Ghost tab
 *  leaves its terminal alone; that event has not changed the terminal route.
 *  Changing a view, or choosing another project, drops the old focused item. */
export function switchView(r: Route, view: View, project: Route['project']): Route {
  const samePage = (project ?? null) === (r.project ?? null)
  if (view === r.view && view === 'ghosts' && samePage) return r
  return { view, project }
}

/** The same page in another engagement. Open items are ids in the old one. */
export function switchProject(r: Route, project: Route['project']): Route {
  return { view: r.view, project, tab: r.tab === 'intel-result' ? undefined : r.tab,
           filter: r.filter, logic: r.logic }
}

/** The engagement to assume when the URL does not name one.
 *
 *  Global views (`/config`, `/users`, `/profile`) carry no project in
 *  their path, but the header selector and the stats beside it still
 *  need one — and dropping back to "All projects" every time someone
 *  opened Site Config meant re-choosing the engagement afterwards.
 *
 *  Best-effort: localStorage throws in a private window, and a
 *  forgotten selection is a smaller problem than a page that will not
 *  render.
 */
const LAST_PROJECT = 'oddjob.last-project'

export function lastProject(): string | null {
  try {
    return window.localStorage.getItem(LAST_PROJECT) || null
  } catch {
    return null
  }
}

export function rememberProject(code: string | null): void {
  try {
    if (code) window.localStorage.setItem(LAST_PROJECT, code)
    else window.localStorage.removeItem(LAST_PROJECT)
  } catch { /* best effort */ }
}


/** The finding the address bar says is open, or null.
 *
 *  A hook rather than a prop threaded down from App, because the
 *  finding window is opened from four places -- the findings grid,
 *  both rollups, and the host window -- and threading it through all
 *  of them is four chances for one of them to set state without
 *  touching the URL, which is the bug this replaced.
 *
 *  Subscribed to both kinds of navigation: `popstate` for Back and
 *  Forward, `onNavigate` for anything that pushed in code.
 */
export function useRouteFinding(): number | null {
  const read = useCallback(() =>
    parse(window.location.pathname, window.location.search).finding ?? null, [])
  const [id, setId] = useState<number | null>(read)
  useEffect(() => {
    const sync = () => setId(read())
    window.addEventListener('popstate', sync)
    const off = onNavigate(sync)
    // Read once on mount too: a component can mount after the
    // navigation that set this, and would otherwise show nothing
    // until the next one.
    sync()
    return () => { window.removeEventListener('popstate', sync); off() }
  }, [read])
  return id
}

/** The tab or expansion named by the address bar, or null.
 *
 *  One reader for every value that lives in `?tab` and `?expand`,
 *  because a value with two readers has to be kept in step with both
 *  -- which is how state stops meaning anything. Views call this once
 *  and wire the result into their own controls, so opening something
 *  by hand-editing the URL opens it exactly as clicking would. */
export function useRouteParam(
  key: 'tab' | 'expand' | 'packet' | 'replay' | 'section' | 'shell'
    | 'jail' | 'session' | 'pane' | 'intelTarget' | 'intelFile' | 'intelLine'
    | 'poc' | 'secret' | 'filter' | 'logic' | 'agenticSession' | 'aitask' | 'agent'
      | 'repoFile' | 'repoLine',
): string | null {
  const read = useCallback(() => {
    const v = parse(window.location.pathname, window.location.search)[key]
    // `packet` and `replay` are numbers on the Route; stringify them so
    // every key this hook returns is a string, which is what the views
    // compare and pass on.
    return v == null ? null : String(v)
  }, [key])
  const [value, setValue] = useState<string | null>(read)
  useEffect(() => {
    const sync = () => setValue(read())
    window.addEventListener('popstate', sync)
    const off = onNavigate(sync)
    // Read once on mount too: a component can mount after the
    // navigation that set this, and would otherwise show nothing
    // until the next one.
    sync()
    return () => { window.removeEventListener('popstate', sync); off() }
  }, [read])
  return value
}

/** A yes/no dialog whose open state lives in the URL.
 *
 *  `?orders=` — presence is the whole signal, so a pasted link opens
 *  the dialog and closing it drops the key. The same shape as
 *  `?finding=` and `?packet=`, but without an id: the dialog has no
 *  object to name, it IS the thing that is open.
 *
 *  Opening is a `push` so Back closes the dialog; closing is a
 *  `replace` so Back does not walk through every click on a dialog. */
export function useOrdersDialog(): [boolean, (v: boolean) => void] {
  const read = useCallback(() =>
    parse(window.location.pathname, window.location.search).orders ?? false, [])
  const [open, setOpen] = useState<boolean>(read)
  useEffect(() => {
    const sync = () => setOpen(read())
    window.addEventListener('popstate', sync)
    const off = onNavigate(sync)
    sync()
    return () => { window.removeEventListener('popstate', sync); off() }
  }, [read])
  const set = useCallback((v: boolean) => {
    const r = parse(window.location.pathname, window.location.search)
    if (v) r.orders = true
    else delete r.orders
    v ? push(r) : replace(r)
  }, [])
  return [open, set]
}

/** A tab whose selection lives in the URL.
 *
 *  The tab is a reading of the same data, not an asset, so it is a
 *  query parameter rather than a path segment -- and it is VALIDATED
 *  here against the set the view rendered, because a stored or pasted
 *  value can name a tab that no longer exists. The worst a stale or
 *  hand-typed URL can do is land on `fallback`, never an empty pane.
 *
 *  Switching is a `replace`, not a `push`: Back walks the pages you
 *  were on, not the tabs you clicked within one. */
export function useTab<T extends string>(
  allowed: readonly T[], fallback: T, routeTab: string | null,
): [T, (t: T) => void] {
  const tab = allowed.includes(routeTab as T) ? (routeTab as T) : fallback
  const setTab = useCallback((t: T) => {
    replace({ ...parse(window.location.pathname), tab: t })
  }, [])
  return [tab, setTab]
}

/** An expansion whose open row lives in the URL.
 *
 *  Same shape as a finding -- presence is the whole signal -- but the
 *  value is the row's identity rather than a number, which differs by
 *  table: a hostname in the vulns rollups, a numeric id in C2. The
 *  view that rendered the row is the only one that knows what it means,
 *  so this hook does not try to validate it; it hands the string back
 *  and lets the view decide whether it names a row that exists. */
export function useExpand(
  routeExpand: string | null,
): [string | null, (id: string | null) => void] {
  const setExpand = useCallback((id: string | null) => {
    replace({ ...parse(window.location.pathname), expand: id ?? undefined })
  }, [])
  return [routeExpand, setExpand]
}

/** The same as `useExpand`, but for a table whose rows can be open at
 *  once — the web view's URL groups. The bar carries them comma-joined;
 *  an order nobody keeps is worse than none, so they are sorted on the
 *  way in. */
export function useExpandMany(
  routeExpand: string | null,
): [Set<string>, (ids: Set<string>) => void] {
  const setExpand = useCallback((ids: Set<string>) => {
    const v = [...ids].sort().join(',')
    replace({ ...parse(window.location.pathname), expand: v || undefined })
  }, [])
  return [new Set(routeExpand ? routeExpand.split(',') : []), setExpand]
}

/** The report open in the Reports view, in the URL like `finding`.
 *
 *  Same reader shape as `useRouteFinding`, and its own key: a report is
 *  a different record. `set(null)` drops the key rather than leaving an
 *  empty value, so presence alone says whether anything is open. */
export function useRouteReport(): [
  number | null,
  (id: number | null, pane?: string) => void,
] {
  const read = useCallback(() =>
    parse(window.location.pathname, window.location.search).report ?? null, [])
  const [id, setId] = useState<number | null>(read)
  useEffect(() => {
    const sync = () => setId(read())
    window.addEventListener('popstate', sync)
    const off = onNavigate(sync)
    sync()
    return () => { window.removeEventListener('popstate', sync); off() }
  }, [read])
  const set = useCallback((next: number | null, pane?: string) => {
    const r = parse(window.location.pathname, window.location.search)
    if (next) {
      r.report = next
      // The pane is set as the report opens, so it describes THIS
      // opening. Reopening the same report plainly clears it rather
      // than inheriting the previous one's History intent.
      if (pane) r.pane = pane
      else delete r.pane
      push(r)
    } else {
      delete r.report
      delete r.pane
      replace(r)
    }
  }, [])
  return [id, set]
}


/** A window opened on top of a view, by record id, in the URL.
 *
 *  `?poc=` and `?secret=` on the Vulns view, `?agenticSession=` and
 *  `?aitask=` on the AI pages. The same shape as
 *  `useRouteReport`: opening is a `push`, so Back closes it; closing is
 *  a `replace` that drops the key, so the bar never carries an empty
 *  value and Back does not walk through every open-and-close. A pasted
 *  link carrying the key opens the window, because the window renders
 *  from this and nothing else. */
export function useRouteId(
  key: 'poc' | 'secret' | 'agenticSession' | 'aitask',
): [number | null, (id: number | null) => void] {
  const raw = useRouteParam(key)
  const n = raw == null ? NaN : Number(raw)
  const id = Number.isInteger(n) && n > 0 ? n : null
  const set = useCallback((next: number | null) => {
    const r = parse(window.location.pathname, window.location.search)
    if (next) {
      r[key] = next
      push(r)
    } else {
      delete r[key]
      replace(r)
    }
  }, [key])
  return [id, set]
}
