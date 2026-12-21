/**
 * Shared ground for the Targets page's enumeration actions.
 *
 * Everything on that menu ends up as a Ghost task, and the three things
 * that go wrong are the same every time: there is no agent to run it,
 * the project routes by region and a pooled task has none, or the flags
 * asked for are not the flags that will run. All three are decided
 * here so the dialogs agree with each other.
 */
import { useQuery } from '@tanstack/react-query'
import { api, type GhostAgent, type GhostRouting } from '../lib/api'

/** Where a task should go. `null` is the project pool. */
export type AgentChoice = number | null

/** Statuses that mean "connected and will pick work up".
 *
 *  `busy` is one of them. An agent running a task is the MOST alive
 *  thing in the fleet — it is mid-heartbeat by definition — but it was
 *  excluded by an `=== 'online'` check, so starting a scan made the
 *  fleet look empty and the Targets page reported no agents while the
 *  Ghost page showed two working. `disabled` is an operator decision and
 *  `offline` is an observation; neither will take work. Nor will
 *  `lost`, which is `busy` after the server has given up on it — the
 *  agent is still holding tasks, so it still looks occupied, but it
 *  has stopped answering and its work has been handed back. */
export const LIVE_STATUSES = ['online', 'busy'] as const

export function isLive(a: GhostAgent): boolean {
  return (LIVE_STATUSES as readonly string[]).includes(a.status)
}

export interface Fleet {
  agents: GhostAgent[]
  /** Connected now — heartbeating or working. Only these pick work up. */
  online: GhostAgent[]
  routing: GhostRouting | null
  loading: boolean
  /** Why nothing can be queued, or null. Shown verbatim in the UI. */
  blocked: string | null
  /** Queueing will work but the operator should know something. */
  caution: string | null
}

/**
 * The fleet, and a plain statement of what it can actually do.
 *
 * "No agent" and "no agent right now" are different: an enrolled agent
 * that is between heartbeats will take the task when it returns, so
 * that is a caution. Nothing enrolled at all means the task would sit
 * in the queue forever, which is a block — a queued task that nothing
 * will ever run looks exactly like a scan in progress.
 */
export function useFleet(project: string | null): Fleet {
  const agents = useQuery({
    queryKey: ['agents', project],
    queryFn: () => api.agents(project as string),
    enabled: !!project,
  })
  const routing = useQuery({
    queryKey: ['ghost-routing', project],
    queryFn: () => api.ghostRouting(project as string),
    enabled: !!project,
  })

  const list = agents.data ?? []
  const live = list.filter(isLive)
  const loading = agents.isLoading || routing.isLoading

  let blocked: string | null = null
  let caution: string | null = null
  if (!loading && !list.length) {
    blocked = `No Ghost agent is enrolled on ${project}. Enumeration runs on `
            + `an agent, not from this browser — enroll one on the Ghost page `
            + `first. Queueing now would leave work nothing picks up, which `
            + `is indistinguishable from a scan in progress.`
  } else if (!loading && !live.length) {
    caution = `No agent on ${project} has checked in in the last 90 seconds. `
            + `The task will be queued and will start whenever one returns — `
            + `it is waiting, not running.`
  }
  return { agents: list, online: live, routing: routing.data ?? null,
           loading, blocked, caution }
}

/** The agent a choice resolves to, or undefined for the pool. */
export function agentOf(fleet: Fleet, choice: AgentChoice): GhostAgent | undefined {
  return choice === null ? undefined : fleet.agents.find((a) => a.id === choice)
}

/**
 * Raw-socket capability for the agent that will run this.
 *
 * `null` means unknowable, which is the honest answer for a pooled task
 * in a mixed fleet: the routing policy picks on the poll, so nothing
 * here can say which agent it will be.
 */
export function rawSockets(fleet: Fleet, choice: AgentChoice): boolean | null {
  const a = agentOf(fleet, choice)
  if (a) return a.privileged
  const pool = fleet.online.length ? fleet.online : fleet.agents
  if (!pool.length) return null
  if (pool.every((x) => x.privileged)) return true
  if (pool.every((x) => !x.privileged)) return false
  return null
}

/** Geo routing refuses a pooled task with no region — see create_pooled_task. */
export function needsRegion(fleet: Fleet, choice: AgentChoice): boolean {
  return choice === null && (fleet.routing?.mode ?? 'mesh') === 'geo'
}

/** Queue one task, pooled or addressed, with the region rule applied. */
export function queue(project: string, choice: AgentChoice, kind: string,
                      args: Record<string, unknown>, region: string) {
  const r = region.trim() || undefined
  return choice === null
    ? api.queuePooledTask(project, kind, args, r)
    : api.queueTask(project, choice, kind, args)
}

/**
 * One task per subject, rather than one task holding a list.
 *
 * A single task with forty targets is one unit of work: one agent
 * takes all forty and the rest of the fleet sits idle, a failure
 * anywhere fails the lot, and the only progress visible is "running"
 * until the whole thing is done. Split, they spread across the fleet
 * under whatever routing the project uses, each reports on its own,
 * and the queue depth is the number of targets left.
 *
 * Addressed to the pool unless an agent was chosen, so mesh can
 * actually use the parallelism the agents advertise.
 *
 * Queued in order and sequentially: the server assigns ids in the
 * order it receives them, and that is the order they run in, so a
 * burst of concurrent POSTs would shuffle the list the operator saw.
 */
export async function queueEach(
  project: string, choice: AgentChoice, kind: string, subjects: string[],
  extra: Record<string, unknown>, region: string,
  rescanUnresponsive = false,
  /** Crawl a URL that has already been crawled. The server refuses to
   *  otherwise, whoever asks and however they ask — see
   *  `queue_per_host`. */
  rescan = false,
): Promise<{ ids: number[]; failed: Array<{ subject: string; why: string }>
             skipped: string[]; alreadyDone: string[] }> {
  // One request, N tasks. This looped and POSTed once per subject,
  // which is fine for a dozen ranges and is 1,738 sequential requests
  // for a reverse-lookup sweep — a minute of waiting, and a minute of
  // load, for work the server does in one statement.
  const r = await api.queueTasksBulk(project, kind, subjects, extra,
                                     choice, region.trim() || undefined,
                                     rescanUnresponsive, rescan)
  // One target out of scope must not cost the rest, so refusals come
  // back named rather than as a thrown error.
  return {
    ids: r.ids,
    failed: Object.entries(r.refused).map(([subject, why]) => ({ subject, why })),
    // Not a refusal and not a failure: a question already answered.
    // Kept separate so the summary can say so — rolling it into either
    // makes a run that did almost nothing read as a run that did
    // everything.
    skipped: Object.keys(r.skipped ?? {}),
    // Already crawled, and `rescan` was not asked for. Separate again:
    // "we did this last week" is a different sentence from "we have
    // never been able to look".
    alreadyDone: r.already_done ?? [],
  }
}

// ------------------------------------------------------------- nmap
/** How many of nmap's commonest UDP ports a `udp` task sweeps when no
 *  ports are named. The agent's `UDPTopPorts` in
 *  ghost/internal/tasks/tasks.go is what actually runs; this copy is for
 *  the previews and has to agree with it. */
export const UDP_TOP_PORTS = 100

/** Which NSE scripts ride with -sV (#558). `curated` is the agent's own
 *  set and the default; `none` and `banner` are for an engagement whose
 *  rules say "version / banner only". backend/app/nmapscripts.py and the
 *  agent both refuse aggressive, or an extra naming --script/-sC/-A,
 *  alongside either of them. */
export type NmapScripts = 'curated' | 'none' | 'banner'

export const NMAP_SCRIPTS: Array<{ value: NmapScripts; label: string;
                                   flag: string; help: string }> = [
  { value: 'curated', label: 'Curated set (default)',
    flag: '--script <curated>',
    help: 'Oddjob’s set: default, safe, vuln, TLS and SMB checks, '
      + 'MySQL/MSSQL empty-password LOGIN ATTEMPTS, SMTP open relay and '
      + 'more. Right for discovery; wrong for a banner-only engagement.' },
  { value: 'banner', label: 'Banner only', flag: '--script banner',
    help: 'Reads what each open port announces. No vuln scripts, no login '
      + 'attempts.' },
  { value: 'none', label: 'No scripts', flag: '(no --script)',
    help: 'Version detection only; the script engine stays off.' },
]

/** The script part of an nmap command line, as the agent builds it for
 *  a scan that runs -sV. Mirrors the scripts block of `nmapArgv`. */
export function nmapScriptsArgv(mode: NmapScripts): string[] {
  if (mode === 'none') return []
  if (mode === 'banner') return ['--script', 'banner']
  return ['--script', '<curated set>', '--script-args',
          'http.useragent=<engagement UA>']
}

export interface NmapOptions {
  /** What the operator is asking for. Whether they get it is another
   *  question — see `nmapPlan`. */
  scan: 'syn' | 'connect' | 'udp'
  versionDetect: boolean
  skipHostDiscovery: boolean
  /** -F: limit the sweep to nmap's 100 commonest ports. Mutually
   *  exclusive with a named port list and with a UDP scan — see
   *  `nmapPlan`, which refuses rather than silently drops it. */
  fast: boolean
  ports: string
  aggressive: boolean
  osDetect: boolean
  /** Have Ghost install nmap (and with it the NSE library) first. */
  installTools: boolean
  /** Which NSE scripts ride with -sV. See `NmapScripts`. */
  scripts: NmapScripts
}

export const NMAP_DEFAULTS: NmapOptions = {
  scan: 'syn', versionDetect: true, skipHostDiscovery: true, fast: false,
  ports: '', aggressive: false, osDetect: false, installTools: false,
  scripts: 'curated',
}

export interface NmapPlan {
  /** Task args for kind `nmap`. */
  args: Record<string, unknown>
  /** What the agent will actually run, for the operator to read. */
  argv: string
  /** True things the operator should know before queueing. */
  warnings: string[]
  /** Reasons this cannot be queued as asked. */
  blockers: string[]
}

/**
 * Turn the dialog's answers into task args, and say what will really run.
 *
 * The agent builds the command line, not us — see `nmapArgv` in
 * ghost/internal/tasks/tasks.go. It adds `-sV` unless the profile is
 * `quick`, adds `-sS` when and only when it has raw sockets, and adds
 * `-F` only when no ports were named. So:
 *
 * - We never put a scan-type flag in `extra`. Asking for `-sT` on a
 *   privileged agent would produce `-sS -sT`, which is the same class of
 *   bug as the `-F` with `-p` pair that shipped once already: nmap
 *   refuses the combination, exits non-zero, and still writes an XML
 *   file that imports as a finished scan over nothing.
 * - We never put `-F` in `extra` either. The agent owns that flag and
 *   already suppresses it when ports are given; a second source for it
 *   would reintroduce exactly the conflict the agent guards.
 * - `-A` already implies `-sV`, `-O`, the default scripts and
 *   traceroute, so when it is on we send neither `-sV` nor `-O`. The
 *   dialog shows those two as on-and-locked rather than letting someone
 *   tick a box that does nothing.
 */
export function nmapPlan(o: NmapOptions, targets: string[],
                         privileged: boolean | null,
                         pooled: boolean): NmapPlan {
  const extra: string[] = []
  const args: Record<string, unknown> = { targets }
  const warnings: string[] = []
  const blockers: string[] = []

  const ports = o.ports.trim()
  if (ports) args.ports = ports
  // The server adds -Pn to every nmap task at hand-over unless the task
  // opts out (see `nmap_skip_discovery` in routers/agents.py), so the
  // box being ticked is the default and UNticking it is what has to be
  // said. Sent as `host_discovery: true` rather than by leaving -Pn
  // out, because leaving it out is exactly what every task did before
  // and now means "use the default".
  if (o.skipHostDiscovery) extra.push('-Pn')
  else args.host_discovery = true

  if (o.aggressive) {
    extra.push('-A')
  } else if (o.osDetect) {
    extra.push('-O')
  }

  // The scripts mode. Sent only when it is not the default, so a task
  // queued from here reads exactly as it did before for anyone who
  // leaves it alone. -A carries -sC, nmap's `default` category, so it
  // contradicts `none` and `banner`; the server and the agent both
  // refuse the pair, and saying so here is kinder than a 422.
  if (o.scripts !== 'curated') {
    args.scripts = o.scripts
    if (o.aggressive) {
      blockers.push(
        `Aggressive (-A) runs nmap's default scripts, which "${
          o.scripts === 'none' ? 'No scripts' : 'Banner only'}" excludes. `
        + 'Untick aggressive (OS detection alone is fine), or choose the '
        + 'curated script set.')
    }
  }

  // The only way to stop the agent adding -sV is the quick profile,
  // which is not merely "the same scan without -sV": it also sets -T4,
  // and -F when no ports were named. Said out loud rather than silently
  // narrowing the scan.
  const quick = !o.versionDetect && !o.aggressive
  if (quick) {
    args.profile = 'quick'
    warnings.push(
      'Turning version detection off selects the agent\'s quick profile. '
      + 'That sets -T4'
      + (ports ? '' : ' and -F, nmap\'s top 100 ports')
      + ' — a narrower scan. The agent still runs -sV on whatever '
      + 'answers, so the script set below still applies.')
  }

  // Fast scan: -F, nmap's hundred commonest ports. The agent owns -F
  // inside the quick profile and already guards it against -p there;
  // this is a second, explicit request for it, so the SAME guards are
  // enforced here rather than left to the agent, which only applies
  // them on the quick path:
  //  - -F and a named port list are mutually exclusive. nmap exits 1 on
  //    the pair and still writes a successful-looking XML over nothing
  //    (the same class of bug the `-sT` note above guards), so it is a
  //    blocker, not a silent drop.
  //  - -F and a UDP scan collide too: the udp branch already asks for
  //    --top-ports, which nmap refuses alongside -F.
  //  - the quick profile already emits -F, so fast on top of it is a
  //    no-op said out loud rather than a duplicated flag.
  // Because -F only ever reaches `extra` when no ports were named, the
  // conflict the agent guards cannot be reintroduced here.
  if (o.fast) {
    if (ports) {
      blockers.push(
        'Fast scan covers nmap\'s 100 commonest ports and cannot be '
        + 'combined with a named port list — nmap refuses -F alongside '
        + '-p. Clear the ports to run a fast scan, or drop fast scan to '
        + 'scan the ports you named.')
    } else if (o.scan === 'udp') {
      blockers.push(
        'Fast scan is -F over the commonest TCP ports and cannot combine '
        + 'with a UDP scan, which already asks for --top-ports — nmap '
        + 'refuses the two together. Untick fast scan, or choose a TCP '
        + 'scan.')
    } else if (quick) {
      warnings.push(
        'The quick profile already limits the scan to -F, nmap\'s top '
        + '100 ports, so fast scan adds nothing on top of it.')
    } else {
      extra.push('-F')
    }
  }

  if (extra.length) args.extra = extra.join(' ')
  // Recorded so the task carries what was asked for, not only what ran.
  // The agent ignores args it does not know.
  args.scan_requested = o.scan

  // UDP is the one choice the agent cannot make for us. -sS and -sT
  // are two ways of asking the same question and the agent picks by
  // what it can do; -sU asks a different question about a different
  // protocol, so it has to be named. This is the only branch that
  // sends `technique`.
  if (o.scan === 'udp') {
    args.technique = 'udp'
    if (!ports) {
      warnings.push(
        `The ${UDP_TOP_PORTS} commonest UDP ports only. A full -sU sweep `
        + 'is both ruinously slow — nmap rate-limits itself against ICMP '
        + 'unreachables — and mostly noise: one sweep produced 42,890 '
        + 'open|filtered rows against 13 genuinely open ports. A hundred '
        + 'stays bounded for the same reason: minutes per host, not hours.')
    }
    warnings.push(
      'A UDP probe that gets no reply is indistinguishable from one a '
      + 'firewall dropped. Only ports nmap can call open are recorded, '
      + 'so "nothing found" here means "nothing answered", not "nothing '
      + 'is listening".')
  }

  if (o.scan === 'udp' && privileged === false) {
    blockers.push(
      'A UDP scan needs raw sockets and this agent has none. Unlike -sS, '
      + 'nmap does not fall back to anything for -sU — it simply fails. '
      + 'Queue this on a privileged agent.')
  }
  if (o.scan === 'udp' && privileged === null) {
    warnings.push(
      'Which agent takes a pooled task is decided when one polls. An '
      + 'agent without raw sockets will fail this outright rather than '
      + 'running something weaker. Name a privileged agent to be sure.')
  }
  if (o.scan === 'syn' && privileged === false) {
    warnings.push(
      'This agent has no raw sockets, so nmap will fall back to a TCP '
      + 'connect scan. That is a different scan — louder on the wire and '
      + 'a different thing to report.')
  }
  if (o.scan === 'connect' && privileged === true) {
    blockers.push(
      'This agent has raw sockets, so Ghost always passes -sS. Oddjob '
      + 'cannot force -sT through it: the agent builds the command line '
      + 'and sending -sT as well would give nmap two scan types. Queue '
      + 'this on an agent without raw sockets to get a connect scan.')
  }
  if (o.scan === 'connect' && privileged === null) {
    warnings.push(
      'Which agent takes a pooled task is decided when one polls, and '
      + 'this fleet is mixed. An agent with raw sockets will SYN scan '
      + 'regardless. Name an agent to be sure of a connect scan.')
  }
  if ((o.aggressive || o.osDetect) && privileged === false) {
    warnings.push(
      'OS detection needs raw sockets. nmap will say it cannot do it and '
      + 'carry on with the rest.')
  }
  if (o.installTools && pooled) {
    blockers.push(
      'Installing is addressed to one agent, not to the pool — the server '
      + 'refuses it. Name the agent you mean to change.')
  }
  if (!targets.length) blockers.push('Nothing to scan.')

  // Mirrors nmapArgv so the preview is the command, not a description
  // of one. The conditional -sS is written as a condition because that
  // is what it is.
  const argv = ['nmap', '-oX', '<task output>']
  if (ports) argv.push('-p', ports)
  if (o.scan === 'udp') {
    // Mirrors the `udp` branch of nmapArgv: -sU, the top list only
    // when no ports were named, then -sV on whatever answered.
    argv.push('-sU')
    if (!ports) argv.push('--top-ports', String(UDP_TOP_PORTS))
    argv.push('-sV')
  } else if (quick) {
    // -sV on the quick path too: the agent has added it there since
    // the quick profile was found to identify nothing.
    argv.push('-T4')
    if (!ports) argv.push('-F')
    argv.push('-sV')
  } else {
    argv.push('-sV')
  }
  if (o.scan !== 'udp') {
    if (privileged === true) argv.push('-sS')
    else if (privileged === null) argv.push('[-sS if the agent has raw sockets]')
  }
  // Every path above runs -sV, so the scripts ride on all of them.
  argv.push(...nmapScriptsArgv(o.scripts))
  argv.push(...extra)
  // One target, because one task per target is what gets queued. The
  // preview used to list them all on one command line, which is no
  // longer what runs: showing `nmap … a b c` for three separate tasks
  // would be a preview of something that never happens.
  argv.push(targets[0] ?? '<target>')

  return { args, argv: argv.join(' '), warnings, blockers }
}

// ------------------------------------------------- reporting back
/**
 * How a dialog reports on work it started, AFTER it has closed.
 *
 * Queueing a sweep is one request that creates thousands of rows. The
 * dialogs used to `await` it with the modal still up, which on a large
 * estate is several seconds of a window that will not close and a
 * button that does nothing — indistinguishable from a hang, and the
 * natural response is to click Queue again.
 *
 * So the dialog hands the work over and closes immediately. The answer
 * arrives here instead, which means refusals arrive here too: a dialog
 * that is already gone cannot show you why nothing was queued, so
 * `severity` exists and a refusal must never be dressed as a success.
 */
export type Report = (message: string,
                      severity?: 'success' | 'error' | 'info') => void

/**
 * Start `work`, close the dialog, and report whatever it returns.
 *
 * The promise outlives the component that created it. That is the
 * point and it is safe: nothing here touches the dialog's state after
 * it unmounts — `report` belongs to the parent, which is still
 * mounted. A dialog that set its own state in `.then()` would be
 * writing to something that no longer exists.
 */
export function detach(work: () => Promise<string>, report: Report | undefined,
                       close: () => void, starting: string) {
  const p = work()
  report?.(starting, 'info')
  close()
  p.then((summary) => report?.(summary, 'success'))
   .catch((e) => report?.(e instanceof Error ? e.message : String(e), 'error'))
}
