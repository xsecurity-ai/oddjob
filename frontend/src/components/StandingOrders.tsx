/** Four policies a project can leave running, and the button that opens them.
 *
 *  Each one queues scans against a client's estate with nobody
 *  watching, so the bar is written to make that obvious rather than to
 *  be tidy:
 *
 *   - **Admin only.** The server refuses a plain user with a 403; a
 *     control that is offered and then rejected teaches people the app
 *     is broken, so it is not offered. A non-admin sees the state,
 *     disabled, because knowing that the estate is being scanned
 *     matters to anyone working on it.
 *   - **Optimistic, but never silently.** A control moves on the
 *     click and the save follows (`lib/optimistic.ts`); waiting seconds
 *     for a busy server made people click twice and send the opposite
 *     value. What made this a "no" before — a toggle that flips and
 *     then quietly flips back, so somebody walks away believing
 *     scanning is on — is answered by the rules there: a refused or
 *     failed save puts the control back AND raises an alert naming the
 *     policy and the reason, and a successful one shows the value the
 *     server returned, not the one that was clicked.
 *   - **nmap is a choice, not a switch.** The hundred commonest ports
 *     and all 65,535 are hours apart in traffic at the far end.
 *
 *  These used to be a strip of controls wedged above the Targets
 *  table: seven switches and selects on one wrapping row, each with
 *  its explanation hidden in a tooltip, and the whole thing eating the
 *  height the table needed. A dialog gives every policy room for the
 *  sentence that says what it will actually do, and it moves the
 *  controls next to the project they belong to rather than onto one
 *  view that happens to show hosts.
 *
 *  What does NOT change is that the state stays visible without
 *  opening anything — the trigger carries the running count, because
 *  "the estate is being scanned right now" must not be a fact you have
 *  to click to learn.
 *
 *  Only with a single project in view: these are per-engagement
 *  settings and there is no sensible "all projects" meaning for them.
 */
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Box, Button, Chip, CircularProgress, Dialog, DialogContent, DialogTitle,
  FormControlLabel, IconButton, MenuItem, Select, Stack, Switch, Tooltip,
  Typography, alpha,
} from '@mui/material'
import CloseIcon from '@mui/icons-material/Close'
import PolicyIcon from '@mui/icons-material/Policy'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { useOrdersDialog } from '../lib/route'
import { useOptimistic } from '../lib/useOptimistic'
import { neon } from '../theme'

/** What each switch is for, in the words the operator needs rather than
 *  the column name. The description says what will actually happen —
 *  "queues", not "enables". */
const SWITCHES = [
  {
    field: 'auto_amass' as const,
    label: 'Amass new domains',
    help: 'Hands every in-scope zone to amass once, as it appears. '
      + 'A zone that has already been enumerated is not sent again.',
  },
  {
    field: 'auto_resolve_ips' as const,
    label: 'Resolve missing IPs',
    help: 'Runs a forward lookup on any hostname with no address '
      + 'recorded. Tried once per name — a lookup that comes back '
      + 'empty is not retried on a loop.',
  },
  {
    field: 'auto_reverse_dns' as const,
    label: 'Name address-only hosts',
    help: 'Runs a reverse lookup on any host named by its address. '
      + 'Several names at one address still comes to you to decide.',
  },
  {
    field: 'auto_vhost' as const,
    label: 'Find other sites on each host',
    help: 'Asks each web origin what OTHER names it answers to. A host '
      + 'serving twelve virtual hosts is twelve applications behind one '
      + 'address, and content discovery cannot see them — it asks what '
      + 'paths exist on a site, not what sites exist on a host.',
  },
  {
    field: 'auto_httpx' as const,
    label: 'Probe every known URL',
    help: 'Asks each URL the project knows what it answers with. The '
      + 'cheapest thing in the catalogue and the one that decides '
      + 'whether anything heavier is worth queueing against a URL.',
  },
]

/** The Ghost's own checks, which run from what the scans above found.
 *  None of them is part of the kitchen sink, so they are never forced.
 *  The two numbers are MAX_WAITING and MAX_PER_DAY in
 *  backend/app/webscans.py. */
const CHECK_LIMIT = 'At most 50 waiting and 500 a day.'
const CHECKS = [
  {
    field: 'auto_params' as const,
    label: 'Find hidden parameters',
    help: 'When a crawl finds a page, tries common parameter names on it and '
      + 'records those that change the answer. Sends up to 150 read-only '
      + 'requests per page, once per page. ' + CHECK_LIMIT,
  },
  {
    field: 'auto_graphql' as const,
    label: 'Check GraphQL endpoints',
    help: 'When a GraphQL address is seen, asks it once what it gives away: '
      + 'its schema, field suggestions, and whether it limits batches and '
      + 'nested queries. Sends a few small queries and never changes data. '
      + CHECK_LIMIT,
  },
  {
    field: 'auto_shares' as const,
    label: 'List Windows file shares',
    help: 'When port 445 is open, connects once without a user name and lists '
      + 'the shares and their top-level names. Sends sign-in traffic that '
      + 'monitoring may report. Never guesses a password, opens a file or '
      + 'writes. ' + CHECK_LIMIT,
  },
]
const XSS_CHECK = {
  field: 'auto_xss' as const,
  label: 'Confirm script injection',
  help: 'When a page has parameters, puts a harmless marker in each and opens '
    + 'the page in a browser on the Ghost to see whether it runs. Sends '
    + 'attack-like requests. Runs again only when the page gains a parameter. '
    + CHECK_LIMIT,
}

// `passive` sends nothing at all; `active` does what `passive` does too.
const JWT = [
  { value: 'off', label: 'Off' },
  { value: 'passive', label: 'Read only' },
  { value: 'active', label: 'Read + test signature' },
]

// Labelled by what the mode DOES, not by the tool that happens to do
// it. The values stay `gobuster` and `both`: they are the wire
// contract with `auto_web` and the name of a task kind, and renaming
// those to match a label would be a migration, not a rename.
const WEB = [
  { value: 'off', label: 'off' },
  // Different questions, which is why `both` exists: a crawl follows
  // what the application links to, brute force asks for paths
  // nothing links to.
  { value: 'crawl', label: 'crawl only' },
  { value: 'gobuster', label: 'brute force only' },
  { value: 'both', label: 'crawl + brute force' },
]

// Two runs, not one. Every technology-detection template is `info`
// severity, so the `-severity critical,high` the vulnerability run
// uses would discard all 1,228 of them — they cannot share a task.
//
// `both+confirm` adds a third run on top: nuclei asked only about the
// CVEs the local corpus already matched to a service on that host by
// EXACT version. That is the "versioning" half of it — the CPE match
// needs a detected version, so a URL whose services gave no version
// produces no confirmation task (which is intended: a product-wide CPE
// match would be every CVE that vendor ever had). The kitchen sink
// holds this selector at `both+confirm`, so the value has to exist in
// the list or MUI renders the selector blank.
const NUCLEI = [
  { value: 'off', label: 'Off' },
  { value: 'vuln', label: 'CVE templates' },
  { value: 'tech', label: 'Fingerprint only' },
  { value: 'both', label: 'CVEs + fingerprint' },
  { value: 'both+confirm', label: 'cve + versioning' },
]

const NMAP = [
  { value: 'off', label: 'Off' },
  { value: 'top100', label: 'Top 100 ports' },
  { value: 'full', label: 'Full TCP' },
]

// A FLOOR, not a mode: the value is the lowest severity worth
// proving, so `medium` means medium, high and critical. Labelled
// "and worse" rather than naming the set, because the set changes
// with the floor and a label that listed it would be the one thing
// on screen that goes stale.
//
// `info` is last and is deliberately unappealing: it means a proof
// for every technology-detection finding on the estate. It exists
// because the floor has to be expressible, not because anybody
// should pick it.
const POC = [
  { value: 'off', label: 'Off' },
  { value: 'critical', label: 'Critical only' },
  { value: 'high', label: 'High and worse' },
  { value: 'medium', label: 'Medium and worse' },
  { value: 'low', label: 'Low and worse' },
  { value: 'info', label: 'Everything, including info' },
]

/** Everything the project does on its own, and what it costs the
 *  client when it does. */
function useStandingOrders(project: string) {
  const qc = useQueryClient()
  const { roleOn } = useAuth()

  const pr = useQuery({
    queryKey: ['project', project],
    queryFn: () => api.project(project),
    enabled: !!project,
  })

  const opt = useOptimistic()
  const keyOf = (f: string) => `orders:${project}:${f}`
  const stored = pr.data as Record<string, unknown> | undefined

  /** Save one policy, optimistically. The PATCH answers with the whole
   *  project, which goes straight into the cache the panel reads — so
   *  what shows after the save is what the server holds, including any
   *  value it normalised, and not what was clicked. */
  const save = (f: string, v: unknown, label: string) => opt.run({
    key: keyOf(f), next: v, label,
    send: () => api.updateProject(project, { [f]: v }),
    reconcile: (p) => (p as unknown as Record<string, unknown>)[f],
    onSuccess: (p) => qc.setQueryData(['project', project], p),
    onSettled: () => void qc.invalidateQueries({ queryKey: ['project', project] }),
  })

  // Every read goes through the override, so a policy that was just
  // clicked shows its new value everywhere at once: the switch, the
  // controls the sink disables, and the running count on the button.
  const on = (f: string) => Boolean(opt.value(keyOf(f), stored?.[f]))
  const nmap = String(opt.value(keyOf('auto_nmap'), pr.data?.auto_nmap) ?? 'off')
  // Read off the typed Project, not through a cast. The cast that was
  // here is why nothing caught `auto_web` being missing from the API
  // response for as long as it was: asserting a shape the type did not
  // have told the compiler to stop checking exactly the field that was
  // never arriving, so the control silently fell back to 'off' on every
  // refetch while the database held the operator's choice.
  const web = String(opt.value(keyOf('auto_web'), pr.data?.auto_web) ?? 'off')
  const nuclei = String(opt.value(keyOf('auto_nuclei'), pr.data?.auto_nuclei) ?? 'off')
  // Not forced by the sink, deliberately — see the Row below.
  const poc = String(opt.value(keyOf('auto_poc'), pr.data?.auto_poc) ?? 'off')
  const jwt = String(opt.value(keyOf('auto_jwt'), pr.data?.auto_jwt) ?? 'off')
  const sink = Boolean(opt.value(keyOf('kitchen_sink'), pr.data?.kitchen_sink))
  // Default on: a project row from before the column existed reads true.
  const aggressive = opt.value(keyOf('nmap_aggressive'),
                               pr.data?.nmap_aggressive ?? true)
  // Default on, like `aggressive`.
  const versionConfirm = Boolean(opt.value(keyOf('auto_version_confirm'),
                                           pr.data?.auto_version_confirm ?? true))
  // Default on. Inert without a model.
  const aiTriage = Boolean(opt.value(keyOf('auto_triage'),
                                     pr.data?.auto_triage ?? true))
  // What is ACTUALLY in force. With the sink open every policy is at
  // its most thorough regardless of the columns underneath, and a
  // panel that showed the stored values would be showing something
  // that is not happening.
  const live = sink
    ? SWITCHES.length + 3
    : SWITCHES.filter((s) => on(s.field)).length
      + (nmap !== 'off' ? 1 : 0) + (web !== 'off' ? 1 : 0)
      + (nuclei !== 'off' ? 1 : 0)
  // Counted outside the sink branch: the sink does not turn proving
  // on, so a project with the sink open AND a floor set has one more
  // order in force than the sink accounts for.
  // Neither is the sink's: agentic testing is its own decision, and
  // auto-approval another.
  const inForce = live + (poc !== 'off' ? 1 : 0) + (versionConfirm ? 1 : 0)
    + [...CHECKS, XSS_CHECK].filter((s) => on(s.field)).length
    + (jwt !== 'off' ? 1 : 0)
    + (on('agentic_testing') ? 1 : 0) + (on('agentic_auto_approve') ? 1 : 0)
    + (on('auto_repo_scan') ? 1 : 0) + (on('auto_source_checks') ? 1 : 0)
    + (on('agentic_auto_edit') ? 1 : 0) + (on('agentic_lead') ? 1 : 0)

  return {
    agentic: on('agentic_testing'), autoApprove: on('agentic_auto_approve'),
    autoEdit: on('agentic_auto_edit'), lead: on('agentic_lead'),
    admin: roleOn(project) === 'admin',
    // Loading only. A save in flight does NOT disable anything: the
    // point is that the control has already moved, and a second click
    // is a new choice the sequence numbers in `optimistic.ts` honour.
    busy: pr.isLoading,
    pending: (f: string) => opt.pending(keyOf(f)),
    save, on, nmap, aggressive, web, nuclei, poc, live: inForce, sink,
    versionConfirm, aiTriage, jwt,
  }
}

/** What the policies that are on have still not done.
 *
 *  The point of a switch that says "everything" is that somebody
 *  stops checking. So it has to be able to answer "is it actually
 *  done", and the answer is derived from the estate rather than from
 *  whether the worker ran.
 *
 *  Silence here is a real answer and is said out loud: an empty gap
 *  list reads as "nothing outstanding", not as a blank panel that
 *  could equally mean the request failed.
 */
function GapReport({ project }: { project: string }) {
  const { data, isLoading, error } = useQuery({
    queryKey: ['standing-order-gaps', project],
    queryFn: () => api.standingOrderGaps(project),
    // Cheap, and the number is the point of looking.
    refetchInterval: 30_000,
  })
  if (isLoading) return null
  if (error) {
    return (
      <Box sx={{ fontSize: 11.5, color: neon.pink, pb: 1 }}>
        Could not check what is outstanding: {(error as Error).message}. That
        is a fact about this request, not about the estate.
      </Box>
    )
  }
  if (!data?.length) {
    return (
      <Box sx={{ fontSize: 11.5, color: neon.green, pb: 1 }}>
        Nothing outstanding — every policy that is on has been applied to
        everything the scope list allows it to touch.
      </Box>
    )
  }
  return (
    <Box sx={{ pb: 1 }}>
      <Box sx={{ fontSize: 11.5, color: neon.yellow }}>
        Still owed:
      </Box>
      {data.map((g) => (
        <Box key={`${g.policy}:${g.what}`}
          sx={{ fontSize: 11, color: alpha(neon.muted, 0.95), pl: 1 }}>
          {g.outstanding} {g.what}
          <Box component="span" sx={{ color: alpha(neon.muted, 0.6) }}>
            {` · ${g.policy}`}
          </Box>
        </Box>
      ))}
    </Box>
  )
}

/** The three columns every row lines up on, so the dialog reads as a
 *  table: a narrow name, the sentence that says what it will do taking
 *  whatever room is left, and the control fixed at the right so every
 *  switch and select sits in one line down the dialog. The explanation
 *  stays on the row rather than in a tooltip — a dialog has room for
 *  it, and a policy that queues traffic at a client should not have to
 *  be hovered to be understood. */
const GRID_COLS = '168px 1fr 190px'

/** One policy, one line of the table. */
function Row({ label, help, children }: {
  label: string; help: string; children: React.ReactNode
}) {
  return (
    <Box sx={{
      display: 'grid', gridTemplateColumns: GRID_COLS, columnGap: 2,
      alignItems: 'flex-start', py: 1.1,
      borderBottom: `1px solid ${alpha(neon.purple, 0.14)}`,
    }}>
      <Box sx={{ fontSize: 12.5, color: neon.text, pt: 0.3 }}>{label}</Box>
      <Box sx={{ fontSize: 11, color: alpha(neon.muted, 0.95),
                 lineHeight: 1.45, pt: 0.3 }}>
        {help}
      </Box>
      <Box sx={{ pt: 0.1, display: 'flex', justifyContent: 'flex-end' }}>
        {children}
      </Box>
    </Box>
  )
}

/** A group's name, heading the rows under it, aligned over the same
 *  columns as the table so it reads as a section rather than a title
 *  dropped on top. Groups put the master switch first, discovery next
 *  (what finds new things to look at), then the scans that act on
 *  what discovery found, in roughly the order a host passes through
 *  them, and the two orders nothing else governs — proving findings
 *  and agentic testing — last. */
function SectionHeader({ children }: { children: React.ReactNode }) {
  return (
    <Box sx={{
      fontSize: 10.5, letterSpacing: 0.8, textTransform: 'uppercase',
      color: neon.cyan, pt: 2, pb: 0.6,
      '&:first-of-type': { pt: 0.5 },
    }}>
      {children}
    </Box>
  )
}

/** The controls themselves. Separate from the dialog so the shape can
 *  be read without the chrome around it. */
export function StandingOrdersControls({ project }: { project: string }) {
  const { admin, busy, pending, save, on, nmap, aggressive, web, nuclei, poc,
          sink, versionConfirm, aiTriage, agentic, autoApprove, autoEdit, lead, jwt } = useStandingOrders(project)
  const anyPending = ['kitchen_sink', 'auto_nmap', 'nmap_aggressive',
    'auto_web', 'auto_nuclei', 'auto_poc', 'auto_version_confirm', 'auto_triage',
    'agentic_testing', 'agentic_auto_approve', 'agentic_auto_edit', 'agentic_lead',
    'auto_jwt', 'auto_xss',
    'auto_repo_scan', 'auto_source_checks',
    ...CHECKS.map((s) => s.field), ...SWITCHES.map((s) => s.field)]
    .some(pending)

  const choiceLabel = (options: { value: string; label: string }[], v: string) =>
    options.find((o) => o.value === v)?.label ?? v

  const pick = (field: string, name: string, value: string,
                options: { value: string; label: string }[],
                forced = false) => (
    // `forced` is the kitchen sink holding this at its most thorough
    // setting. Shown at that value and disabled, rather than left
    // showing a stored value that is not what is happening.
    <Select size="small" value={value} disabled={!admin || busy || forced}
      data-order={field} data-pending={pending(field) ? 'true' : undefined}
      onChange={(e) => void save(field, e.target.value,
        `set ${name} to “${choiceLabel(options, e.target.value)}”`)}
      sx={{ fontSize: 11.5, height: 28, minWidth: 170,
            color: value === 'off' ? neon.muted : neon.yellow }}>
      {options.map((o) => (
        <MenuItem key={o.value} value={o.value} sx={{ fontSize: 11.5 }}>
          {o.label}
        </MenuItem>
      ))}
    </Select>
  )

  /** One of the Ghost's own checks. */
  const check = (s: { field: string; label: string; help: string }) => (
    <Row key={s.field} label={s.label} help={s.help}>
      <FormControlLabel
        sx={{ m: 0 }}
        control={
          <Switch size="small" checked={on(s.field)} disabled={!admin || busy}
            slotProps={{ input: { 'data-order': s.field } as object }}
            onChange={(e) => void save(s.field, e.target.checked,
              `turn “${s.label}” ${e.target.checked ? 'on' : 'off'}`)} />
        }
        label="" />
    </Row>
  )

  return (
    <Stack>
      <Box sx={{
        display: 'grid', gridTemplateColumns: GRID_COLS, columnGap: 2,
        pb: 0.6, borderBottom: `1px solid ${alpha(neon.purple, 0.3)}`,
        fontSize: 10, letterSpacing: 0.6, textTransform: 'uppercase',
        color: alpha(neon.muted, 0.8),
      }}>
        <Box>Order</Box>
        <Box>What it does</Box>
        <Box sx={{ textAlign: 'right' }}>Setting</Box>
      </Box>

      {!admin && (
        <Box sx={{ fontSize: 11.5, color: neon.yellow, pb: 1 }}>
          Only a project admin can change these. Shown because knowing
          the estate is being scanned matters to anyone working on it.
        </Box>
      )}

      {/* One switch instead of eight, for the engagement where the
          answer to every "should we also..." is yes.

          It does not COPY values into the other controls — the
          server resolves it when the policies are read — so
          turning it off returns the project to whatever was set
          before rather than to whatever the sink left behind. The
          controls below are disabled rather than altered while it
          is on, which is what says so. */}
      <SectionHeader>Everything at once</SectionHeader>
      <Row label="Kitchen sink"
        help={'Every discovery order and scan below, at its most thorough, '
          + 'and kept that way: full TCP scans, crawling and content discovery, and '
          + 'nuclei including confirmation runs. Your individual '
          + 'settings are kept underneath and come back when you turn '
          + 'this off. It does NOT turn on hidden parameters, GraphQL, '
          + 'file shares, script injection or web tokens, nor anything '
          + 'under Proving and attacking: turn those on yourself. It '
          + 'does NOT turn on Certificate Transparency or '
          + 'archived-URL lookups — those send the client’s domain to '
          + 'a third party and stay behind their own decision.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={sink} disabled={!admin || busy}
              slotProps={{ input: { 'data-order': 'kitchen_sink' } as object }}
              onChange={(e) => void save('kitchen_sink', e.target.checked,
                `turn the kitchen sink ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>

      {sink && <GapReport project={project} />}

      <SectionHeader>Discovery — finding new things to look at</SectionHeader>
      {SWITCHES.map((s) => (
        <Row key={s.field} label={s.label} help={s.help}>
          <FormControlLabel
            sx={{ m: 0 }}
            control={
              <Switch size="small" checked={sink || on(s.field)}
                disabled={!admin || busy || sink}
                slotProps={{ input: { 'data-order': s.field } as object }}
                onChange={(e) => void save(s.field, e.target.checked,
                  `turn “${s.label}” ${e.target.checked ? 'on' : 'off'}`)} />
            }
            label="" />
        </Row>
      ))}

      <SectionHeader>Scanning — acting on what discovery found</SectionHeader>
      <Row label="nmap new hosts"
        help={'Scans hosts that have never been scanned. Top 100 is '
          + "nmap's own fast list; Full TCP is all 65,535 ports, plus a "
          + "UDP pass over nmap's top 100 UDP ports, and is hours of "
          + 'traffic at the far end.'}>
        {pick('auto_nmap', 'nmap new hosts', sink ? 'full' : nmap, NMAP, sink)}
      </Row>

      {/* How thorough the scan above is, not whether it runs — so on
          by default, and not counted as an order in force. The sink
          holds it on, like everything else at its most thorough. */}
      <Row label="nmap OS detection"
        help={'Scans new hosts with -sV -O -A: OS detection, traceroute '
          + 'and nmap’s default scripts as well as the version scan. TCP '
          + 'only; the UDP pass (top 100 ports) is unchanged. A Ghost without raw sockets '
          + 'cannot do -O and says so in the task summary.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={sink || aggressive}
              disabled={!admin || busy || sink}
              slotProps={{ input: { 'data-order': 'nmap_aggressive' } as object }}
              onChange={(e) => void save('nmap_aggressive', e.target.checked,
                `turn nmap OS detection ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>

      <Row label="Web discovery"
        help={'Crawls each web address this project knows, asks for paths '
          + 'nothing links to, or both. A crawl follows the application’s '
          + 'own links; brute forcing asks for 4,751 paths it does not. '
          + 'Both against a large estate is a great deal of traffic at '
          + 'the far end.'}>
        {pick('auto_web', 'web discovery', sink ? 'both' : web, WEB, sink)}
      </Row>

      <Row label="nuclei"
        help={'Runs nuclei against every web address this project knows. '
          + 'CVE templates are critical and high only, and exclude anything '
          + 'needing a login. Fingerprinting records what the service IS '
          + 'against the service itself rather than filing hundreds of '
          + 'informational findings. CVE templates send a known exploit’s '
          + 'request at a production system — the engagement has to have '
          + 'authorised that.'}>
        {pick('auto_nuclei', 'nuclei', sink ? 'both+confirm' : nuclei, NUCLEI, sink)}
      </Row>

      {/* Its own switch, not a nuclei mode: it never starts a broad run.
          Default ON (a project row from before the column reads true). */}
      <Row label="Confirm version matches"
        help={'When a reported version matches a CVE exactly, a finding is '
          + 'filed as a version match. This runs nuclei against that '
          + 'endpoint with -id naming ONLY those CVEs, and records whether '
          + 'a template matched. A CVE with no nuclei template is noted '
          + 'and never queued. Scope and the rules of engagement apply.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={versionConfirm}
              disabled={!admin || busy}
              slotProps={{ input: { 'data-order': 'auto_version_confirm' } as object }}
              onChange={(e) => void save('auto_version_confirm', e.target.checked,
                `turn version-match confirmation ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>

      {CHECKS.map(check)}
      {/* Not part of the kitchen sink: it reads the client's source code,
          and names a provider's server rather than a host in scope. */}
      <Row label="Scan repositories"
        help={'Scans each source code repository after every pull, for code '
          + 'patterns, secrets and vulnerable dependencies, and pulls it again '
          + 'on a schedule (daily unless Site Config says otherwise), scanning '
          + 'only the files that changed. Only repositories that are authorized '
          + 'and have been pulled once. An uploaded archive or an exposed .git '
          + 'is never pulled by itself.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={on('auto_repo_scan')} disabled={!admin || busy}
              slotProps={{ input: { 'data-order': 'auto_repo_scan' } as object }}
              onChange={(e) => void save('auto_repo_scan', e.target.checked,
                `turn repository scanning ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>

      <Row label="AI source checks"
        help={'After a pull, a model reads the files that changed for flaws, '
          + 'and tries to disprove what it finds. Only on a repository where '
          + 'somebody has started a run and seen its cost, and within that '
          + 'run\'s token limit. The code goes to the model this project uses. '
          + 'Nothing is sent to a target.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={on('auto_source_checks')} disabled={!admin || busy}
              slotProps={{ input: { 'data-order': 'auto_source_checks' } as object }}
              onChange={(e) => void save('auto_source_checks', e.target.checked,
                `turn AI source checks ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>

      <SectionHeader>Proving and attacking — nobody reviews these first</SectionHeader>
      {check(XSS_CHECK)}
      <Row label="Check web tokens"
        help={'When a captured request or answer holds a JSON Web Token, reads '
          + 'it for weak settings and sends nothing. “Read + test signature” '
          + 'also sends unsigned copies of it back to the page it was used on, '
          + 'with read-only requests, to see whether the signature is checked. '
          + 'Once per kind of token on each host. ' + CHECK_LIMIT}>
        {pick('auto_jwt', 'web token checks', jwt, JWT)}
      </Row>

      {/* Last, and the only one the kitchen sink does not touch. Every
          other order turns a scanner up; this one has a model write a
          check for a specific finding and then fires it, so what
          reaches the client is something nobody reviewed first. */}
      <Row label="prove findings"
        help={'Builds a proof for every finding at or above the severity '
          + 'you choose — the value is a floor, so Medium covers medium, '
          + 'high and critical — runs it, and records whether it '
          + 'reproduced. Covers the backlog as well as new findings. The '
          + 'proof is re-runnable, so the same artefact answers “is this '
          + 'real” now and “has it been fixed” later. Needs the agent '
          + 'configured to write them and a Ghost online to run them. '
          + 'Unlike every other order here this one sends a payload '
          + 'written for the occasion rather than a scanner’s own '
          + 'traffic, which is why the kitchen sink leaves it alone.'}>
        {pick('auto_poc', 'prove findings', poc, POC)}
      </Row>

      <Row label="AI triage"
        help={'The model records true positive or needs investigating on '
          + 'each new finding, with its reason; false positive only when a '
          + 'proof disproved it. A person\u2019s verdict is never changed. '
          + 'Findings already here are only triaged when you ask (Vulns, '
          + 'Validation). Needs the agent configured.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={aiTriage}
              disabled={!admin || busy}
              slotProps={{ input: { 'data-order': 'auto_triage' } as object }}
              onChange={(e) => void save('auto_triage', e.target.checked,
                `turn AI triage ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>

      {/* Not part of the kitchen sink, either of them. */}
      <Row label="Agentic testing"
        help={'When a target’s port scan, web scans and nuclei have finished '
          + 'and something on it is open, opens a session in which Oddjob’s agent tests that one host '
          + 'further, only through a Ghost. Each session waits for approval '
          + 'under AI, Waiting Approvals, and so does every hand-written '
          + 'request, template scan or fuzzing run inside it. Turning this '
          + 'off stops the sessions that are running.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={agentic} disabled={!admin || busy}
              slotProps={{ input: { 'data-order': 'agentic_testing' } as object }}
              onChange={(e) => void save('agentic_testing', e.target.checked,
                `turn agentic testing ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>
      <Row label="Auto-approve agentic testing"
        help={'Nobody is asked: approves everything agentic testing would wait '
          + 'for, whatever the other approval settings say. That covers '
          + 'starting sessions, hand-written requests, nuclei runs, fuzzing, '
          + 'and every script written to prove a finding, also on a host '
          + 'shared with another project. Recorded as approved automatically, '
          + 'under your name. Scope, rules of engagement, deny rules, the '
          + 'Ghost-only rule and budgets still apply, and password guessing '
          + 'is never run.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={autoApprove}
              disabled={!admin || busy || (!agentic && !autoApprove)}
              slotProps={{ input: { 'data-order': 'agentic_auto_approve' } as object }}
              onChange={(e) => void save('agentic_auto_approve', e.target.checked,
                `turn agentic auto-approval ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>
      <Row label="Let sessions edit and delete records"
        help={'With auto-approve on, lets these sessions change and delete what '
          + 'Oddjob has recorded about targets, with nobody looking: findings, '
          + 'services, notes, web pages and credentials. Never users, Ghosts, '
          + 'scope or settings. Turning auto-approve off turns this off too.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={autoEdit}
              disabled={!admin || busy || (!autoApprove && !autoEdit)}
              slotProps={{ input: { 'data-order': 'agentic_auto_edit' } as object }}
              onChange={(e) => void save('agentic_auto_edit', e.target.checked,
                `turn editing by agentic sessions ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>
      <Row label="Let AI tasks work as a team"
        help={'An AI task may start a planner and minions, each with its own '
          + 'conversation. They have no more rights than the task, and their '
          + 'turns and tokens count against its limits. A team spends those '
          + 'faster than one agent.'}>
        <FormControlLabel
          sx={{ m: 0 }}
          control={
            <Switch size="small" checked={lead}
              disabled={!admin || busy}
              slotProps={{ input: { 'data-order': 'agentic_lead' } as object }}
              onChange={(e) => void save('agentic_lead', e.target.checked,
                `turn AI task teams ${e.target.checked ? 'on' : 'off'}`)} />
          }
          label="" />
      </Row>

      <Stack direction="row" spacing={1}
        sx={{ alignItems: 'center', pt: 1.2, minHeight: 24 }}>
        {/* Subtle, and never a reason to wait: the controls have
            already moved. A failure is not written here — the control
            it belonged to has been put back and the app-wide alert
            names it, which still reads after this dialog is closed. */}
        {(busy || anyPending) && (
          <CircularProgress size={13} sx={{ color: neon.muted }} />
        )}
        {anyPending && (
          <Box sx={{ fontSize: 11, color: neon.muted }}>saving…</Box>
        )}
      </Stack>
    </Stack>
  )
}

/** The trigger, for the header beside the project's own configuration.
 *
 *  It carries the running count rather than hiding it behind the
 *  click: these policies scan a client's estate unattended, and
 *  "three running" is the one thing about them that has to be true on
 *  screen without being asked for.
 */
export function StandingOrdersButton({ project }: { project: string }) {
  // In the url as `?orders=`, so a link to the standing orders opens
  // them for whoever receives it, and Back closes them.
  const [open, setOpen] = useOrdersDialog()
  const { live, admin } = useStandingOrders(project)

  return (
    <>
      <Tooltip title={admin
        ? 'Work this project does on its own as hosts arrive. Every '
          + 'candidate is checked against the scope list before anything '
          + 'is queued.'
        : 'Work this project does on its own. Only a project admin can '
          + 'change it.'}>
        <Button size="small" startIcon={<PolicyIcon fontSize="small" />}
          onClick={() => setOpen(true)}
          sx={{
            textTransform: 'none', fontSize: 12.5, minWidth: 0,
            py: 0.25, px: 1,
            color: live ? neon.yellow : neon.muted,
            '&:hover': { color: live ? neon.yellow : neon.cyan,
                         background: alpha(live ? neon.yellow : neon.cyan, 0.08) },
          }}>
          <Box component="span" sx={{ display: { xs: 'none', md: 'inline' } }}>
            Standing orders
          </Box>
          {live > 0 && (
            <Chip size="small" label={live} sx={{
              ml: 0.7, height: 17, fontSize: 10, color: neon.yellow,
              bgcolor: alpha(neon.yellow, 0.16),
              '& .MuiChip-label': { px: 0.7 } }} />
          )}
        </Button>
      </Tooltip>

      <Dialog open={open} onClose={() => setOpen(false)}
        maxWidth="md" fullWidth>
        <DialogTitle sx={{ pb: 0.5 }}>
          <Stack direction="row" sx={{ alignItems: 'center' }}>
            <Stack spacing={0.3} sx={{ flex: 1 }}>
              <Typography sx={{ fontSize: 14, letterSpacing: 0.6,
                                textTransform: 'uppercase', color: neon.cyan }}>
                Standing orders · {project}
              </Typography>
              <Box sx={{ fontSize: 11, color: neon.muted }}>
                What this engagement does on its own, with nobody watching.
                Every candidate is checked against the scope list before
                anything is queued.
              </Box>
            </Stack>
            <IconButton size="small" onClick={() => setOpen(false)}>
              <CloseIcon fontSize="small" sx={{ color: neon.muted }} />
            </IconButton>
          </Stack>
        </DialogTitle>
        <DialogContent>
          <StandingOrdersControls project={project} />
        </DialogContent>
      </Dialog>
    </>
  )
}
