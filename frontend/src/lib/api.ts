/** Typed client for the Oddjob API. Mirrors backend/app/schemas.py. */

export interface Page<T> { items: T[]; total: number; limit: number; offset: number }

export interface WebAsset {
  id: number
  url: string
  host: string | null
  kind: string
  third_party: boolean
  name: string | null
  /** null means the URL did not say — a fingerprinted bundle. NOT
   *  "current": unknown and up-to-date are different answers. */
  version: string | null
  /** What the version rests on: a person, the file's own header, or its URL. */
  version_source?: 'person' | 'header' | 'url' | null
  version_evidence?: string | null
  /** Where the file came from after redirects. */
  final_url?: string | null
  seen_on: number
  sha256: string | null
  bytes: number | null
  content_type: string | null
  status_code: number | null
  fetched: boolean
  first_page: string | null
  /** The pages that pull this in. The asset holds the bytes once;
   *  these are the sightings. */
  loaded_by: string[]
  /** What this asset is CARRYING: findings raised out of its own
   *  bytes, not findings on the host that serves it. A CDN bundle's
   *  host is somebody else's infrastructure; the bundle is ours to
   *  answer for. */
  /** Whether the scanners have read this file. A different question
   *  from `fetched`: the bytes can be here with nothing having looked
   *  at them yet, and on a large estate that is the usual state for
   *  most of the rows. Without it a zero in Findings means both
   *  "clean" and "not looked at". */
  scanned: boolean
  vulns: number
  criticals: number
  highs: number
  /** Counted apart from the total. A stored credential is not a
   *  severity — it is the one finding somebody goes looking for by
   *  name, and burying it in a total is how it gets missed. */
  secrets: number
}

export interface Project {
  id: number; code: string; name: string; client: string | null
  /** The operation's internal name — a client code is ACME, its operation name FALCON.
   *  The code is the client's and goes in their deliverables; the
   *  codename is what the scan directories and Slack channels use. */
  codename: string | null
  description: string | null; status: string
  /** Standing orders: work the project does on its own as hosts
   *  arrive. All default off — each one queues scans at a client. */
  auto_amass: boolean
  auto_resolve_ips: boolean
  auto_reverse_dns: boolean
  /** 'off' | 'top100' | 'full'. Not a boolean: the hundred commonest
   *  ports and all 65,535 are hours apart in traffic at the far end. */
  auto_nmap: string
  /** -sV -O -A on standing-order TCP scans. Default on. */
  nmap_aggressive: boolean
  /** 'off' | 'crawl' | 'gobuster' | 'both'. Crawling follows what the
   *  application links to; content discovery asks for what it does
   *  not, so neither covers the other. */
  auto_web: string
  auto_nuclei: string
  /** Standing order: agentic sessions once a target's scans are done. */
  agentic_testing: boolean
  /** Standing order: approve what those sessions would wait for. */
  agentic_auto_approve: boolean
  auto_repo_scan: boolean
  auto_source_checks: boolean
  agentic_auto_edit: boolean
  agentic_lead: boolean
  /** "off", or the lowest severity worth proving — the value is a
   *  floor, so "medium" covers medium, high and critical. */
  auto_poc: string
  /** Ask each web origin what OTHER names it answers to. */
  auto_vhost: boolean
  /** Probe every URL the project knows. */
  auto_httpx: boolean
  /** The Ghost's own checks. Not part of `kitchen_sink`. */
  auto_params: boolean
  auto_graphql: boolean
  auto_shares: boolean
  auto_xss: boolean
  /** 'off' | 'passive' (sends nothing) | 'active'. */
  auto_jwt: string
  /** Everything on, at its most thorough. Resolved by the server when
   *  the policies are read rather than copied into the fields above,
   *  so turning it off returns the project to whatever was set
   *  before. Does NOT imply the lookups that send the client's domain
   *  to a third party. */
  kitchen_sink: boolean
  /** Extra content-discovery paths, one per line. APPENDED to the
   *  wordlist the agent carries, never replacing it. */
  url_wordlist: string | null
  /** What tools that send a User-Agent should call themselves. null
   *  means the agent's own attributable default. */
  user_agent: string | null
  /** Rotate the User-Agent per task from the vendored pool instead of
   *  sending `user_agent`. When true the static value above is ignored
   *  (and the field is greyed out in the UI). */
  user_agent_random: boolean
  /** Bash run as root on every AWS Ghost's EC2 host after the Ghost
   *  container starts, during provisioning. null or empty is a no-op.
   *  Setting it is admin-only (root RCE on each instance); it is
   *  readable on the instance by design, so it is not treated as a
   *  secret here. */
  ghost_post_install: string | null
  /** The other two sentences in the authorisation letter. The scope
   *  list has always been enforced config; these are now too.
   *
   *  null at either end means UNBOUNDED — which is what every project
   *  had before this existed, and is not the same as "starts now". */
  engagement_starts_at: string | null
  engagement_ends_at: string | null
  /** The most intrusive technique this engagement permits:
   *  read_only | state_changing | destructive. Defaults to
   *  `destructive`, i.e. everything, because this arrived after
   *  engagements were already running. */
  max_impact: string
  /** Whether a crawl may send a secret it found to the secret's
   *  issuer to confirm it is live. Defaults to true. */
  validate_secrets: boolean
  /** Confirm version-match findings with a nuclei run naming only their
   *  CVEs. On by default. Separate from `auto_nuclei`: it never starts a
   *  broad template run. */
  auto_version_confirm: boolean
  auto_triage: boolean
  /** The token itself is never returned — only whether an override exists. */
  slack_token_set: boolean
  /** Whether a notification posted now would reach a channel: a token
   *  resolves AND the channel has been seen in the workspace. Distinct
   *  from `slack_token_set`: a project on the site-wide bot has no
   *  override of its own and working Slack. */
  slack_active: boolean
  /** present: seen in the workspace. missing: the workspace answered
   *  and it was not there. unknown: Slack could not be asked, which is
   *  NOT the same as missing. no_token: nothing to ask with. */
  slack_channel_state: 'present' | 'missing' | 'unknown' | 'no_token'
  slack_channel_checked_at: string | null
  slack_channel_error: string | null
  /** site | override | both — which token(s) the project posts through. */
  slack_delivery: string
  slack_channel: string | null
  /** debug | default | quality | validated_only — how much this project's channel hears.
   *  null means it follows the site default (Site Config → Slack). Set
   *  live from Slack with `/oddjob verbosity`. */
  slack_verbosity: string | null
  total_targets: number; total_services: number; total_vulns: number; total_pocs: number
  created_at: string; updated_at: string
  llm_connection_id?: number | null
  agent_max_jobs?: number | null
  agent_token_limit?: number | null
  agent_cost_limit?: number | null
}

/** The target color palette, and what each color means here. */
export interface TargetColors {
  palette: { key: string; hex: string }[]
  legend: Record<string, string>
}

/** One row of the project timeline (`/api/timeline`). */
export interface TimelineItem {
  /** UTC. */
  at: string
  kind: 'scan' | 'finding' | 'host' | 'credential' | 'proof' | 'shell' | 'report' | 'event'
  ref: string | null
  title: string
  detail: string | null
  host: string | null
  status: string | null
}

/** What a tag can be put on. */
export type TagType = 'target' | 'vuln' | 'service'

/** One tag in use, and how many of each type carry it (`/api/tags`). */
export interface TagCount {
  tag: string
  target: number
  vuln: number
  service: number
  total: number
}

/** The body for adding or removing tags. Targets accept `hosts` as well
 *  as `ids`; vulns and services are named by `ids` only. */
export interface TagIn {
  type: TagType
  ids?: number[]
  hosts?: string[]
  tags: string[]
}

/** What `/api/tags` and `/api/tags/remove` return. */
export interface TagResult {
  /** Rows the request named that this engagement could find. */
  matched: number
  /** Ids / hosts named that it could not. */
  not_found: string[]
  changed: number
}

/** The certificate httpx saw, from `Target.extra.tls`. Every field is
 *  optional: a key the scanner did not send is absent, never defaulted. */
export interface TlsInfo {
  tls_version?: string; cipher?: string
  not_before?: string; not_after?: string
  subject_cn?: string; subject_org?: string | string[]
  issuer_cn?: string; issuer_org?: string | string[]
  serial?: string
  self_signed?: boolean; expired?: boolean; mismatched?: boolean
  revoked?: boolean; untrusted?: boolean; wildcard_certificate?: boolean
}

/** Fingerprints and infrastructure facts, from `Target.extra.httpx`. */
export interface HttpxFingerprint {
  jarm?: string; favicon_mmh3?: string; favicon_md5?: string
  cname?: string | string[]
  cdn?: boolean | string; cdn_name?: string; cdn_type?: string
  asn?: { as_number?: string | number; as_name?: string; as_country?: string }
  a?: string[]; aaaa?: string[]
}

export type TargetReachability = 'unknown' | 'reachable' | 'partial' | 'blocked'

/** Where one WAF evidence record came from. `configuration` was read off
 *  the product's own configuration; `observation` is anything else
 *  somebody saw; `saved_capture` cites an exchange in this installation. */
export type WafSource = 'saved_capture' | 'configuration' | 'observation'

/** The cited exchange, as far as THIS project may see it: a summary and
 *  never a body, headers or cookies.
 *
 *  Present only when the capture is attributed to the reading project —
 *  `capture_provenance` `own` or `shared`. An exchange captured by
 *  another engagement, by a tool on a target shared with one, or with no
 *  recorded origin at all is withheld WHOLE: `capture` is null and
 *  `capture_withheld` says why. So there is no `in_project` flag to
 *  misread here — a capture that would have set it false never arrives. */
export interface WafCapture {
  id: number; url: string; method: string | null; status_code: number | null
}

/** Who captured the cited exchange, from its own recorded sources rather
 *  than from the target it hangs off — a shared target shares the target,
 *  not the fact that this engagement fetched something. */
export type WafCaptureProvenance =
  | 'own' | 'shared' | 'other' | 'ambiguous' | 'unattributed'

/** One dated, endpoint-scoped WAF evidence record — the evidence BEHIND a
 *  target's `observed_waf` / `reachability` / `waf_notes`, never a roll-up
 *  into them. `null` on `product` or `observed_result` means "not stated",
 *  which is not the same as "unknown" and not the same as "none". */
export interface WafObservation {
  id: number; target_id: number; project_code: string
  endpoint: string
  product: string | null
  observed_result: TargetReachability | null
  source: WafSource
  /** When it was observed, if anybody said. Never defaulted to the time
   *  of writing. */
  observed_at: string | null
  recorded_at: string
  recorded_by: string | null
  note: string | null
  web_address_id: number | null
  capture: WafCapture | null
  /** Derived per read: `capture_deleted` means the record cited an
   *  exchange that is gone, so what is left is somebody's account of it. */
  provenance: 'capture' | 'capture_deleted' | 'recorded'
  /** Null when nothing is cited. */
  capture_provenance: WafCaptureProvenance | null
  /** Why `capture` is null although an exchange IS cited, or null. Never
   *  names another engagement, and never claims the capture does not
   *  exist — it means this record's evidence could not be checked here. */
  capture_withheld: string | null
  /** Read-only and TENTATIVE: the installation's second opinion, offered
   *  and never adopted into `product`. Withheld with the capture, because
   *  it is derived from that capture's response. */
  suggested_product: string | null
  suggestion: string | null
}

/** What a person may write. Who and when it was written is the server's. */
export interface WafObservationWrite {
  endpoint: string
  web_address_id?: number | null
  product?: string | null
  observed_result?: TargetReachability | null
  source?: WafSource
  observed_at?: string | null
  note?: string | null
}

export interface Target {
  id: number; host: string; project_id: number; project_code: string
  /** The operator's color tag: a palette key ("red", "green", …) or
   *  null. What it means is the project's legend (`targetColors`). */
  color?: string | null
  /** Every engagement this target belongs to, holding project first,
   *  when it is SHARED; empty for an ordinary one-project target. It is
   *  one row: services and findings are the same in each. */
  shared_projects?: string[]
  /** host: a machine at an address. mobile: an application named by
   *  its bundle/package id, with no IP and no meaningful liveness.
   *  cloud: a managed resource, named as its provider names it.
   *  repo: a source code repository, named by its clone URL or org/slug. */
  kind: 'host' | 'mobile' | 'cloud' | 'repo'
  /** Which cloud, for kind=cloud. */
  provider: string | null
  /** The first address observed, or null. A host legitimately has
   *  several — an A record, a AAAA record, more behind a load balancer
   *  — so this is a convenience for the places that can show one, and
   *  `ip_addresses` is the whole truth. */
  ip_address: string | null
  /** Every address, oldest observation first. */
  ip_addresses: string[]
  /** Tri-state: true responding, false probed-no-response, null not probed. */
  alive: boolean | null
  observed_waf: string | null
  reachability: TargetReachability
  waf_notes: string | null
  hacked: boolean
  os: string | null; notes: string | null; tags: string | null
  /** Populated by a scan import; a hand-made target has none of these. */
  os_accuracy: number | null
  mac_address: string | null; mac_vendor: string | null
  hostnames: string[]
  /** Anything the scanner reported that has no column: uptime, traceroute,
   *  competing OS matches, host-level NSE output, and the httpx
   *  `tls` / `httpx` blocks. */
  extra: { httpx?: HttpxFingerprint; tls?: TlsInfo } & Record<string, unknown>
  /** Which provider naming template this host's NAME matches, e.g.
   *  `gcp-compute`, or null for a name somebody chose.
   *
   *  Derived server-side from the hostname — see
   *  backend/app/cloudnames.py. It says nothing about whether the
   *  host matters: a `*.bc.googleusercontent.com` with an open port
   *  is a finding, the PTR just is not its name. */
  cloud_family: string | null
  /** Which cloud, when the name is a provider template. */
  cloud_provider: string | null
  /** True when the provider assigns the name per address, so it
   *  carries no information about who is using it. These are the
   *  rows worth condensing; a name chosen inside a cloud is not. */
  cloud_ephemeral: boolean
  /** ISO code of the first located address, or null when none has
   *  been. Read `geo_pending` before reading null as "not known": a
   *  null with addresses still unlooked-up means nobody asked. */
  geo_country: string | null
  geo_country_name: string | null
  /** Every distinct country this host's addresses are in. More than
   *  one is normal behind a CDN or an anycast front, and is usually
   *  the most interesting thing on the row. */
  geo_countries: string[]
  /** Addresses never looked up. Non-zero means the blank is a gap in
   *  our coverage, not a fact about the host. */
  geo_pending: number
  total_vulns: number; total_criticals: number; total_highs: number
  total_pocs: number; total_ports: number
  /** Number of web addresses recorded for this target. */
  web_count: number
  /** Open services recognised as web servers, crawled or not. */
  web_services?: number
  created_at: string; updated_at: string
}

/** One web server on a target: an origin to open. */
/** One DNS resource record seen at a target's name (nslookup). */
export interface DnsRecord {
  rtype: string
  name: string
  value: string
  ttl: number | null
  first_seen: string
  last_seen: string
}

export interface WebOrigin {
  url: string; port: number | null; title: string | null
  status_code: number | null
  /** Pages recorded under it; 0 for a web service nobody has crawled. */
  pages: number
}

/** The state of, or the result of, locating a project's addresses.
 *
 *  Three outcomes rather than two, deliberately: `located` is an
 *  answer, `unknown` means asked and the databases hold nothing, and
 *  `remaining` means never asked. Collapsing the last two is how a
 *  coverage gap comes to read as a finished job. */
export interface GeoReport {
  /** False when geolocation is off or no database is installed. A
   *  configuration state, not an error — `note` says which switch. */
  usable: boolean
  note: string
  /** address -> "Tokyo, Japan (AS2497 Internet Initiative Japan)" */
  located: Record<string, string>
  unknown: string[]
  /** Never asked. After a run, what the batch limit left behind. */
  remaining: number
}

export interface Service {
  id: number; target_id: number; host: string; project_code: string
  port: number; protocol: string; state: string
  /** UNKNOWN when a port answered but could not be identified. An empty
   *  value means nothing has looked at it, which is a different claim. */
  name: string | null; product: string | null; version: string | null
  /** What the service said about itself — "nginx 1.25". Shown as
   *  "Version"; the field keeps the scanners' name for it. */
  banner: string | null
  /** What a person recorded about it. Deliberately not the banner. */
  notes: string | null
  extrainfo: string | null; tunnel: string | null
  method: string | null; confidence: number | null; reason: string | null
  cpe: string[]
  /** Port-level NSE output, keyed by script id. */
  scripts: Record<string, string>
  created_at: string; updated_at: string
}

export interface Vuln {
  id: number; target_id: number; host: string; project_code: string
  title: string; severity: string; status: string
  /** Who owns `severity` (#526/#528): `scanner`, which the next import
   *  may move, or `operator`, which it may not. */
  severity_source?: string | null
  /** What a PERSON concluded, as opposed to `status`, which is what
   *  has been done about it. Defaults to `needs_investigating`:
   *  a scanner has not decided anything. */
  triage: string
  /** Why the current verdict was reached, who recorded it and when
   *  (#533). All null when nobody has since these were stored; earlier
   *  rationale is on the host's timeline. */
  triage_note?: string | null
  triage_by?: string | null
  triage_at?: string | null
  /** CVSS 3.1 base vector, the score the server works out from it, and
   *  who chose it: `model` (a suggestion) or `person`. */
  cvss_vector?: string | null
  cvss_score?: number | null
  cvss_source?: string | null
  port: number | null; protocol: string | null
  /** Source location for code findings (SAST/SCA). null for network. */
  file_path: string | null; line_number: number | null
  /** The repository a source code finding is in, the commit it was read
   *  at, and the commit whose changes put its verdict in doubt. */
  repository_id?: number | null; repo_commit?: string | null; recheck_commit?: string | null; code_confirmed_commit?: string | null
  description: string | null; remediation: string | null
  external_id: string | null
  created_at: string; updated_at: string

  /** Which tool reported it. null for a finding somebody typed in,
   *  and for anything imported before the lifecycle existed. */
  scanner: string | null
  /** When a scan first reported it and when one last did. NOT
   *  created_at/updated_at, which move when somebody edits a
   *  severity or writes a remediation. */
  first_seen_at: string | null
  last_seen_at: string | null
  /** new | present | resolved | unconfirmed.
   *
   *  Four, not three. `unconfirmed` means nothing that reports this
   *  kind of finding has looked since it was last seen — it is a
   *  real answer and not a hedged `resolved`. */
  lifecycle: string
  /** The sentence behind that word. `resolved` is a claim, and a
   *  reader is entitled to see what it rests on. */
  lifecycle_why: string | null
  /** When a tool that reports this kind of finding last looked at
   *  this host. null means never. */
  last_looked_at: string | null

  /** "Not Available" | "Available, Confirmed" | "Available, Not
   *  Confirmed". Available means a script exists; Confirmed means it
   *  ran and worked. */
  poc_state: string
  /** The sentence behind "Not Confirmed" — never run, the host did
   *  not answer, it ran and matched nothing. Three different places
   *  to go, so the word alone is not enough. */
  poc_detail: string | null
  /** The proof to open, or null when there is none. */
  poc_id: number | null

  /** For a secret finding: valid | invalid | undetermined | skipped |
   *  pending | not_run. Null when the finding carries no credential. */
  secret_validation?: string | null

  /** How it was published: validated | could_not_validate |
   *  not_validated | published_override. Null: entered by a person, or
   *  older than validation. */
  validation_state?: string | null
  validation_reason?: string | null
  validation_evidence?: string | null
}

export type HeldState = 'candidate' | 'false_positive'

/** A finding that is not a vulnerability entry. */
export interface HeldFinding {
  id: number
  host: string
  title: string
  severity: string
  scanner: string | null
  port: number | null
  state: string
  reason: string | null
  evidence: string | null
  queued_at: string | null
  finished_at: string | null
}

export interface ValidationStatus {
  counts: Record<string, number>
  model_configured: boolean
  ghost_online: boolean
  worker: string | null
  triage_worker: string | null
  triage_queued: number
  /** Which proof scripts run by themselves. */
  approval_mode: 'read_only' | 'all'
  approval_days: number
  total: number
  items: HeldFinding[]
}

/** What validating a secret found. Never carries the value. */
export interface SecretValidationDetail {
  status: string
  validator: string | null
  contacted: string[]
  message: string | null
  validated_at: string | null
  requested_at: string | null
  requested_by: string | null
}

/** One proof, with the script in it. */
export interface PocDetail {
  id: number
  vuln_id: number | null
  target_id: number
  host: string
  project_code: string
  title: string
  state: string
  detail: string | null
  /** The script. null when the build was refused — the row
   *  records that a proof was attempted and could not be written,
   *  which is not the same as one nobody has asked for. */
  template: string | null
  /** bash | python, or `nuclei` for a legacy template (never run). */
  language: PocLanguage
  /** SHA-256 of `template`; approving sends it back. */
  script_sha256: string | null
  /** Is the current text approved to run? Never for a legacy template. */
  approved: boolean
  /** Approved by the server's validator, not a person. */
  auto_approved: boolean
  approved_by: string | null
  approved_at: string | null
  target_url: string | null
  exit_code: number | null
  verdict: string | null
  validated_at: string | null
  updated_at: string | null
}

export type PocLanguage = 'nuclei' | 'python' | 'bash'

/** One place the scope document says two things about a host. */
export interface ScopeConflict {
  host: string
  address: string
  in_entry_id: number
  in_entry: string
  out_entry_id: number
  out_entry: string
  /** How many in-scope hosts share this address. One means the
   *  exclusion was about this host; several means it was about
   *  shared infrastructure, which points the other way. */
  shared_with: number
  /** shared | single */
  kind: string
  /** Which of the two entries the evidence points at removing:
   *  `out_entry` or `in_entry`. */
  suggestion: string
}

export interface ScopeConflicts {
  project: string
  conflicts: ScopeConflict[]
  hosts: number
  shared: number
  single: number
  detail: string
}

/** What changed between the last scan and the one before it. */
export interface VulnLifecycle {
  project_code: string
  counts: Record<string, number>
  meaning: Record<string, string>
  /** Per scanner: when it last looked, and at how many hosts. Makes
   *  the counts readable — "0 resolved" from a tool that has not run
   *  in six weeks is not good news. */
  scanners: { scanner: string; hosts: number; last_looked_at: string | null }[]
  unconfirmed_hosts: string[]
}

/** One host carrying the same finding. */
export interface VulnOccurrence {
  id: number; target_id: number; host: string; project_code: string
  port: number | null; protocol: string | null
  status: string; severity: string
}

/** One stored credential, with the asset it was found in.
 *
 *  `asset_url`/`path`/`line` are null when the origin was never
 *  recorded in columns — rows written before they existed whose
 *  description did not parse. That is "not recorded", not "no
 *  URL", and the table says so rather than showing a blank. */
/** The file a credential was found in, positioned on it.
 *
 *  `body` may be a WINDOW rather than the whole file: a `raw` bundle
 *  is routinely megabytes on one line, and sending all of it to
 *  highlight forty characters in the middle is what `offset` and
 *  `first_line` exist to avoid.
 *
 *  `match_start`/`match_end` are character offsets INTO `body`, not
 *  into the file — the window is already subtracted. They are what
 *  the highlight uses: a line number names the whole of a minified
 *  file and so points at nothing. */
/** One readable rendering of the asset a credential sits in. */
export interface SourceView {
  origin: string
  path: string
  bytes: number
  /** Produced for this request rather than read from storage — so
   *  its line numbers have never been stored and cannot be quoted. */
  generated: boolean
  /** The file the finding was recorded against. Only this one has a
   *  meaningful `line`. */
  recorded: boolean
}

export interface SecretSource {
  path: string
  /** raw | beautified | source. A line in `beautified` is a line in
   *  a file we produced, not in the developer's own source. */
  origin: string
  generated: boolean
  /** The origin of the file the finding was RECORDED against, which
   *  is not always the one on screen. */
  recorded_origin: string
  /** Every rendering that can be asked for. */
  views: SourceView[]
  asset_url: string | null
  line: number | null
  body: string
  total: number
  offset: number
  first_line: number
  truncated: boolean
  match_start: number | null
  match_end: number | null
  /** confirmed | moved | found | absent — see the endpoint. Four
   *  answers, because scrolling confidently to the wrong place is
   *  worse than saying the file has shifted, and quoting a line from
   *  a rendering the scanner never read is worse again. */
  located: string
}

/** A port a Ghost has been told to hold open for callbacks.
 *
 *  `enabled` and `state` are different facts and the UI must not
 *  collapse them: one is what an operator asked for, the other is
 *  what the Ghost managed. A port nginx already owns is a failure
 *  somebody has to be told about.
 */
export interface C2Listener {
  id: number
  agent_id: number
  agent_name: string | null
  /** Whether this server is holding that Ghost's shell tunnel right
   *  now. A listener on a Ghost nothing can reach is catching
   *  nothing we can see. */
  agent_online: boolean
  /** Where a payload is told to call back TO: the ghost's public
   *  address, and what it is called from a public resolver. Which
   *  one you want depends on the target — an address always works,
   *  a name survives the address changing. */
  agent_ip: string | null
  agent_name_public: string | null
  /** Why there is no name. "no PTR record" and "the resolver could
   *  not be reached" are different facts and only the first is
   *  about the address. */
  agent_name_note: string | null
  /** False when the ghost says it cannot bind below 1024. `null`
   *  means it has not told us, which is not the same — warning on
   *  null would warn about ghosts that are fine. */
  agent_can_bind_privileged: boolean | null
  protocol: string
  port: number
  enabled: boolean
  /** pending | bound | failed. `pending` means the Ghost has not
   *  reported — which is a third answer, not a quiet failure. */
  state: string
  state_detail: string | null
  state_at: string | null
  note: string | null
  /** Shells that have landed on it. The number that says whether a
   *  listener is doing its job. */
  sessions: number
}

export interface C2Session {
  id: number
  project_code: string
  host: string | null
  target_id: number | null
  agent_name: string | null
  /** `reverse` (a callback the ghost caught), `host` (a terminal the
   *  operator opened to the ghost's own box), or `jail` (a host terminal
   *  the ghost confined to one target's addresses). Shown apart because
   *  they are: a foothold on a client host vs a shell on our own box vs a
   *  shell on our box leashed to one host. */
  kind: string
  peer: string | null
  /** Whose address that is — country, city, ASN, organisation.
   *  null when geolocation is off or the address is private.
   *
   *  "Is this our payload or somebody scanning the internet" is the
   *  first question a callback raises, and a bare address does not
   *  answer it. */
  peer_geo: {
    country: string | null; country_name: string | null
    city: string | null; asn: number | null; org: string | null
  } | null
  /** pending | shell | scanner | silent — whether anything on the
   *  far end behaves like a shell.
   *
   *  `silent` is NOT `scanner`: nothing answered, which is not the
   *  same as something answering wrongly. A real shell can be slow
   *  or speak its own protocol, so these stay visible. */
  /** Whether the ghost terminated TLS for this callback. One
   *  listener takes both — a plain `nc` and a `socat openssl:` land
   *  on the same port — so this is per session, and it says whether
   *  the shell crossed the client's network in cleartext. */
  encrypted: boolean
  probe: string
  probe_note: string | null
  listen_port: number | null
  /** open | closed | lost. `lost` means the tunnel went, not the
   *  shell: the far end may be perfectly alive and what vanished is
   *  our route to it. */
  state: string
  label: string | null
  /** Whether the server can reach it RIGHT NOW. A session can be
   *  `open` and not connected — the Ghost reconnected and has not
   *  re-offered it — and somebody about to type needs to know. */
  connected: boolean
  exchanges: number
  opened_at: string | null
  last_seen_at: string | null
  /** For a `jail` session: the addresses the ghost confined this terminal
   *  to. null for every other kind. The leash, shown so an operator can
   *  see exactly what this shell could reach. */
  jail_cidrs: string[] | null
}

export interface C2Exchange {
  id: number
  seq: number
  /** Null for output that arrived unprompted — a banner, a background
   *  job. A shell emits no marker saying where one command's output
   *  ends, so the pairing is best effort and says so. */
  command: string | null
  output: string | null
  actor: string | null
  at: string | null
}

export interface SecretRow {
  vuln_id: number
  secret: string
  detector: string | null
  /** The scanner's own rule id (`np.jwt.1`) when it differs from the
   *  display name in `detector`; null when they are the same. */
  detector_rule?: string | null
  asset_url: string | null
  path: string | null
  line: number | null
  host: string | null
  project_code: string
  severity: string
  triage: string
  title: string
  /** The same three states the findings table shows. A credential is
   *  a finding, so "has this been proved" is the same question here. */
  poc_state: string
  poc_detail: string | null
  poc_id: number | null
  /** Asked for, not yet written. Distinct from "no proof": one is
   *  nobody asked, the other is a queue. */
  poc_requested: boolean
  /** valid | invalid | undetermined | skipped | pending | not_run. */
  validation?: string | null
  validator?: string | null
  validation_contacted?: string[]
  /** yes | no | unknown | pending | not_run (#541). */
  live?: string | null
  validated_at?: string | null
  /** `validator:<name>` when the triage was set by automatic verification. */
  triage_by?: string | null
}

/** A finding in full, with every host it was found on. */
export interface VulnsByTargetRow {
  host: string
  project_code: string
  total: number
  critical: number; high: number; medium: number; low: number; info: number
  /** Findings here that have a proof, and findings somebody asked to
   *  have proved that the worker has not reached yet. */
  proofs: number
  requested: number
  /** Triage breakdown for this host's findings. */
  triage_fp: number
  triage_tp: number
  triage_untriaged: number
}

/** A rollup, and whether it is all of it. A bare list cannot say
 *  "there was more", and on FALCON the by-title rollup is 5,013 rows
 *  — a limit that cut it silently would look complete. */
export interface Rollup<T> {
  items: T[]
  truncated: boolean
  /** How many rows the rollup has in total, so a paged view can say
   *  "100 of 10,860". Null when the caller took the whole thing. */
  total: number | null
}

/** A page of a rollup. The same shape as the findings query: the
 *  database filters, sorts and pages it. `filters` narrows WHICH
 *  findings feed each row's counts — applied before the GROUP BY, so
 *  a host or title whose findings all fall out disappears from the
 *  rollup rather than arriving with a zero beside it. */
export interface RollupQuery {
  q?: string
  sort?: string
  order?: 'asc' | 'desc'
  limit?: number
  offset?: number
  /** Chained column filters, as JSON (see `filtering.py`). */
  filters?: string
  logic?: 'and' | 'or'
}

/** One finding AT one severity.
 *
 *  Unique on (title, severity), not title alone: the same title does
 *  arrive at two severities because scanners disagree, and rolling
 *  those together forces a choice between reporting the worst — which
 *  overstates the other — and listing both in a cell that cannot be
 *  sorted or counted. Two rows states it plainly. */
export interface VulnsByTitleRow {
  title: string
  severity: string
  hosts: number
  total: number
  proofs: number
  requested: number
  /** Triage breakdown for this (title, severity) group. */
  triage_fp: number
  triage_tp: number
  triage_untriaged: number
}

/** A captured exchange that shows a finding. */
export interface FindingExchange {
  web_id: number
  role: 'proof' | 'control' | 'related'
  method: string
  url: string
  status_code: number | null
}

export interface VulnDetail extends Vuln {
  /** Proof first. */
  traffic?: FindingExchange[]
  /** Why a true positive has no CVSS vector yet. */
  cvss_pending?: string | null
  has_secret?: boolean
  secret_validation_detail?: SecretValidationDetail | null
  /** An exposed `.git` this finding names, which a person may pull. */
  exposed_git_url?: string | null
  occurrences: VulnOccurrence[]
  /** Whether the hosts were grouped by identifier or by title. */
  grouped_by: string
  /** When a later scan could not clear this finding because it was
   *  configured differently, WHICH part changed. Empty when there is
   *  nothing to say — "the configuration changed" on its own is a
   *  dead end for whoever reads it. */
  configuration_changed: string[]
}

export interface Poc {
  id: number; target_id: number; host: string; project_code: string
  title: string; status: string; path: string | null
  exit_code: number | null; notes: string | null
  created_at: string; updated_at: string
}

/** One place a target was discovered in.
 *
 *  A cloud resource is in no CIDR, nothing links to it and no port
 *  scan meets it — the file that named it is the only reason we know
 *  it exists, and this is that file.
 *
 *  **An empty list means NOT RECORDED, never "found nowhere".** Only
 *  the code that discovers a target writes provenance, and only the
 *  asset sweep does: a target typed in by hand, loaded from a scan
 *  import or created before this existed has none, and nothing in the
 *  system knows where it came from. Rendering that as an absence of
 *  sources would state a fact nobody established. */
export interface TargetOrigin {
  id: number; target_id: number
  /** `asset` — named in the code of a web asset this project fetched. */
  source: string
  /** The bundle the identifier was read out of. Snapshotted at
   *  discovery, so it outlives the asset being refetched or deleted. */
  asset_url: string | null
  /** Which recovered file inside that bundle. `src/config.ts` out of a
   *  source map says far more than "somewhere in app.min.js". */
  file_path: string | null
  /** The page that bundle was first seen on. */
  page_url: string | null
  /** Every page known to load that bundle, capped — read live from
   *  the page references, because a page crawled later genuinely is
   *  another site this resource was found on. */
  pages: string[]
  pages_total: number
  /** Hostname of the page it was found on, for a one-value cell.
   *  Null when no page is known, which is not the same as none. */
  site: string | null
  created_at: string
}

export interface TargetDetail {
  target: Target; services: Service[]; vulns: Vuln[]; pocs: Poc[]
  intel?: { has_intel: boolean; file_count: number; path: string; readme_preview: string }
  implants: Implant[]
  /** Where this target came from. Empty means nothing recorded it —
   *  see `TargetOrigin`. */
  origins: TargetOrigin[]
  /** Credentials a task against this target will carry: assigned by hand
   *  or filed under one of its names. See app/credauth.py on the backend. */
  credentials: Credential[]
}

/** Worst-first. Severity is a string in the DB, so every sort needs this —
 *  alphabetically "critical" sorts below "high" and above "info", which is
 *  actively misleading in a findings table. */
export const SEVERITY_RANK: Record<string, number> = {
  critical: 0, high: 1, medium: 2, low: 3, info: 4,
}

export interface NameCount { name: string; count: number }

export interface ExploreHost {
  host: string; project_code: string; port: number; protocol: string
  state: string; name: string | null; banner: string | null
  vulns: number; criticals: number
}

export interface Explore {
  dimension: 'port' | 'service'
  value: string
  protocol: string | null
  total_services: number
  total_hosts: number
  by_state: Record<string, number>
  service_names: NameCount[]
  ports: NameCount[]
  products: NameCount[]
  banners: NameCount[]
  vulns_total: number
  vulns_by_severity: Record<string, number>
  hosts: ExploreHost[]
  truncated: boolean
}

export interface Credential {
  id: number; project_id: number; project_code: string
  host: string | null; service: string | null; port: number | null
  username: string | null
  /** null when the caller is readonly on the project — see secret_set. */
  secret: string | null
  secret_set: boolean
  kind: string; source: string | null; validated: string; notes: string | null
  created_at: string; updated_at: string
}

/** One provisioned test account: the account a browser signup made, or the
 *  one a recorded sign-in renews. Beside the captured credentials, not
 *  among them — see docs/credentials-recorder.md.
 *
 *  Never carries a value and never carries a cookie. `session` is what we
 *  HOLD, not what it contains. Only a scoped Ghost receives material. */
export interface TestAccount {
  id: number
  label: string
  /** `https://app.acme.example` — one account belongs to one application. */
  origin: string
  /** `signup` runs once, ever. `signin` is the renewable one. */
  kind: 'signup' | 'signin'
  /** authenticated | not_authenticated | unknown | unrecorded */
  state: string
  /** Why the last check said what it said, in the operator's words. */
  state_detail: string | null
  checked_at: string | null
  retired_at: string | null
  target_id: number | null
  recorded: boolean
  repeatable: boolean
  has_trace?: boolean
  can_renew?: boolean
  replay_active?: boolean
  readiness?: 'retired' | 'runnable' | 'trace_only' | 'signup_only' | 'unrecorded'
  validation?: RecordingValidation
  validation_task_id?: number | null
  candidate_validation?: RecordingValidation
  candidate_task_id?: number | null
  /** The names of the values the flow needs AND we hold. Names only. */
  secrets: string[]
  session: { state: string; obtained_at: string; expires_at: string | null } | null
  /** Replay and the recorder accept any certificate this origin presents.
   *  An account's own property, on its one origin — never a site-wide or
   *  session-wide setting. Absent on servers that predate it, which reads
   *  as `false` (normal verification); see `accountsAllowInvalidTls`. */
  allow_invalid_tls?: boolean
  created_at: string
}

export type RecordingValidation = 'none' | 'pending' | 'passed' | 'failed' | 'unknown'

export interface AccountRecording {
  id: number
  account_id: number | null
  kind: 'signup' | 'signin'
  state: string
  started_at: string | null
  closed_at: string | null
  trace_at: string | null
  has_trace: boolean
  trace_events: number | null
  trace_dropped: number | null
  validation: RecordingValidation
  validation_detail?: string | null
  replay_task_id: number | null
}

export interface AccountRecordingsPage {
  items: AccountRecording[]
  returned: number
  offset: number
  limit: number
  next_offset: number | null
}

export interface RecordingTrace {
  events: (Record<string, unknown> & { kind: string; ts?: number })[]
  dropped: number
}

export interface SignInPreparation {
  task_id: number
  validation: 'pending'
  account: TestAccount
}

export type SignInTraceAction = 'fill' | 'click' | 'page' | 'navigation' | 'human' | 'check' | 'submit'
export type SignInTraceStep = Partial<Record<SignInTraceAction, number>> & {
  name?: string
  selector?: string
  marker?: string
  marker_index?: number
}

export interface SignInReview {
  steps: SignInTraceStep[]
  summary: string
}

/** The API's `allow_invalid_tls` with "absent" read as off, and only
 *  `true` read as on — a string "false" from a hand-written proxy must not
 *  put a warning chip on an account that verifies normally. */
export function accountsAllowInvalidTls(a: { allow_invalid_tls?: boolean }): boolean {
  return a.allow_invalid_tls === true
}

/** What `POST /record` returns: the job, and the ONE time the owner token
 *  is sent. The token is what stops a second operator attaching to this
 *  browser.
 *
 *  `desktop_ws_path` is the second socket: cookie + `{t:'auth'}` first,
 *  then `{t:'ready'}` and binary RFB only. It is optional because the
 *  field is newer than the route; `RecorderDialog` says so plainly rather
 *  than falling back to a screenshot. */
export interface RecordingStarted {
  job: number
  token: string
  origin: string
  agent_id: number
  /** The control socket: JSON both ways, traces and saved/bye. */
  ws_path: string
  /** The viewer socket: binary RFB once `ready` arrives. */
  desktop_ws_path?: string | null
}

/** One recorded step. A `fill` names its field and the VALUE BY NAME —
 *  the value itself is never in a step and never crosses the socket.
 *  The canonical shape lives in `lib/recorder.ts`, next to the code that
 *  reads it; re-exported here so API types stay in one place. */
export type { RecordedStep } from './recorder'

export interface Action {
  id: number; kind: string; service_id: number; status: string
  result: string | null; error: string | null
  created_at: string; finished_at: string | null
}

export interface BulkOpResult {
  kind: string; requested: number; changed: number; skipped: number; errors: string[]
  /** For a delete: its items in the trash, and whether some is gone for good. */
  trash_ids: number[]; permanent: boolean
}

/** What became of a deleted target, finding or report. */
export interface Deleted {
  trash_ids: number[]; retention_days: number; permanent: boolean
  moving: boolean; restorable_until: string | null; kept_elsewhere: boolean
}
export type TrashKind = 'target' | 'finding' | 'report'
export interface TrashItem {
  id: number; kind: TrashKind; record_id: number; name: string; host: string | null
  state: 'trashed' | 'moving' | 'restoring'
  deleted_at: string; deleted_by: string | null
  via: 'person' | 'chat' | 'session' | 'mcp' | 'api_key'; via_detail: string | null
  reason: string | null; purge_at: string; closed_out: boolean
  size_bytes: number; contents: Record<string, number>
  /** A live target with the same name. */
  found_again: number | null; error: string | null
}
export interface TrashPage {
  total: number; size_bytes: number; retention_days: number; follows_site: boolean
  next_purge_at: string; items: TrashItem[]
}
export interface TrashRestore {
  restored: { id: number; kind: TrashKind; name: string; record_id: number
              state: 'restored' | 'restoring' | 'merged'
              not_restored: Record<string, number> }[]
  failed: { id: number; error: string; merge_into?: string | null }[]
}
export interface TrashRetention {
  /** What applies; 0 keeps nothing. */
  days: number; site_days: number; project_days: number | null; max_days: number
}
export interface TrashImpact {
  days: number; current_days: number; lowers: boolean; in_trash: number
  removed_at_next_purge: number; warning: string
}

export type EntityKind = 'targets' | 'services' | 'vulns' | 'pocs' | 'credentials'

export interface SettingSpec {
  key: string; group: string; label: string
  /** `dsn` is a connection string: stored whole, returned with only
   *  the password masked, so you can still see which database it is. */
  type: 'text' | 'number' | 'bool' | 'select' | 'secret' | 'dsn'
  options?: string[]; default?: unknown; help?: string
  /** What a select shows for each option, when the value itself would not
   *  explain the choice. */
  option_labels?: Record<string, string>
  /** Which Test button governs this field; it cannot be saved untested. */
  gate?: 'smtp' | 'google' | 'postgres'
  /** Show this field only when every named setting has the given value.
   *  Keeps the Agent group from showing three providers' credentials at
   *  once when only one of them is in use. */
  show_if?: Record<string, unknown>
}
export interface SettingsBundle {
  spec: SettingSpec[]
  groups: string[]
  values: Record<string, unknown>
  /** Secrets are never sent back — only whether one is stored. */
  secrets_set: Record<string, boolean>
}
/** A name pointing at a service that hands out subdomains to whoever
 *  asks first.
 *
 *  `verdict` is not a severity, and the four values do not point the
 *  same way. `dangling` and `fingerprint` are evidence the name is
 *  unclaimed; `live` is evidence it is claimed and serving, which is
 *  the answer most of the time; `candidate` is the absence of all
 *  three, kept visible because "points at Heroku, could not check"
 *  is a real state and not a finding. See backend/app/takeover.py. */
export interface Takeover {
  id: number
  hostname: string
  cname: string
  cname_chain: string[]
  provider: string
  /** False when the name is not freely re-registerable — the record
   *  still dangles, but it is hygiene rather than a hostile takeover. */
  claimable: boolean
  verdict: 'dangling' | 'fingerprint' | 'live' | 'candidate'
  evidence: string | null
  state: string
  note: string | null
  target_id: number | null
  seen_at: string | null
  /** How hard it would ACTUALLY be to take the name. Derived from the
   *  provider's claim process, capped by how much evidence there is:
   *  an unchecked row is never better than `hard`, however easy the
   *  provider. */
  difficulty: 'easy' | 'medium' | 'hard' | 'impossible'
  /** What that difficulty means as a finding severity. */
  severity: string
  /** What an operator would do, in order. Present whatever the
   *  difficulty — an `impossible` row carries the reason and what to
   *  do instead. */
  steps: string[]
}

/** A SOCKS5 credential for one ghost. Never carries the password:
 *  that is returned once, by the call that makes it. */
export interface ProxyGrant {
  id: number
  username: string
  note: string | null
  created_at: string | null
  expires_at: string | null
  last_used_at: string | null
  revoked_at: string | null
}

export type ProxyOutcome =
  'allowed' | 'refused_auth' | 'refused_agent' | 'refused_scope' | 'refused_command'
  | 'refused_policy' | 'refused_rate'

export type TrafficRelayState = 'refused' | 'not_relayed' | 'transferred' | 'closed_no_bytes' | 'unobserved'

/** One connection the ghost proxy allowed or refused. The volume,
 *  duration and SNI fields are null on a refusal and while the relay
 *  is still open: null is "no answer", never zero. */
export interface ProxyConnection {
  id: number
  at: string
  project_code: string | null
  transport: 'socks5' | 'http_connect' | null
  closed_at: string | null
  duration_ms: number | null
  agent_id: number | null
  agent_name: string | null
  grant_id: number | null
  grant_username: string | null
  grant_note: string | null
  host: string
  port: number
  outcome: ProxyOutcome | string
  relay_state: TrafficRelayState
  reason: string | null
  bytes_up: number | null
  bytes_down: number | null
  /** The server name in the client's TLS ClientHello, read in the clear. */
  tls_sni: string | null
  /** The TLS name differs from the host the scope gate ruled on. */
  sni_mismatch: boolean
  /** Ciphertext as far as anyone can tell: an SNI was seen, or a TLS port. */
  encrypted: boolean
}

export interface ProxyConnectionPage {
  rows: ProxyConnection[]
  total: number
  limit: number
  offset: number
  next_cursor?: string | null
  /** What is and is not captured. The server's words, shown as given. */
  note: string
}

export interface ProxyConnectionFilter {
  agent_id?: number; grant_id?: number; outcome?: string; host?: string
  since?: string; until?: string; limit?: number; offset?: number
}

export interface GhostTrafficFilter extends ProxyConnectionFilter {
  transport?: string; port?: number; cursor?: string; target?: string; relay_state?: TrafficRelayState
}

export interface GhostTrafficTarget {
  target: string; project_code: string; connections: number
  allowed: number; refused: number; transferred: number; ghosts: number; last_seen: string
}

export interface ProxyAssetPolicy {
  blocked: boolean
  connections_per_minute: number | null
}

export interface GhostTrafficPolicy extends ProxyAssetPolicy {
  assets: Record<string, ProxyAssetPolicy>
}

export interface WebAddress {
  id: number; target_id: number; service_id: number | null
  host: string; project_code: string
  url: string; scheme: string; port: number | null; path: string
  /** "" when the source never said. Part of the row's identity, so
   *  GET /login and POST /login are different addresses. */
  method: string
  status_code: number | null; title: string | null
  content_type: string | null; content_length: number | null
  webserver: string | null; tech: string[]
  sources: string | null
  /** True once something actually fetched it, as opposed to referencing it. */
  crawled: boolean
  notes: string | null
  created_at: string; updated_at: string
}
export interface DomainCandidate {
  id: number; name: string; root_domain: string
  source: string; score: number; reason: string | null
  state: string; times_seen: number; created_at: string
}
/** `searched` means amass has already walked this zone, or a task to
 *  walk it has already been raised — the same disjunction the
 *  `auto_amass` standing order skips on. It was hardcoded false for a
 *  while, which left an operator no way to tell a finished zone from a
 *  waiting one and had them re-running work the fleet had done. */
export interface DomainRoot { domain: string; known_hosts: number; searched: boolean }
export interface AgentStep {
  kind: string; text: string; tool: string | null
  args: Record<string, unknown>; result: string | null
}
export interface AgentStatus {
  configured: boolean; provider: string; model: string
  source: string
  /** For a local provider, the server the backend will call. */
  endpoint: string | null
  /** api-key | oauth | not set — they use different auth headers. */
  token_kind: string
  allow_writes: boolean; max_steps: number; tools: string[]
  detail: string | null
}
/** One message in a shared agent thread. */
export interface AgentTurn {
  id: number
  seq: number
  role: 'user' | 'assistant'
  text: string
  steps: AgentStep[]
  /** Who typed it, for a user turn. The point of sharing the thread
   *  is knowing which of you already asked. */
  author: string | null
  at: string | null
}

/** An agent conversation, owned by the ENGAGEMENT rather than by the
 *  browser that started it. Switching project lands on that
 *  project's threads, never carries this one across. */
export interface AgentSession {
  id: number
  project_code: string
  title: string | null
  /** Set when the thread belongs to one target — see
   *  `targetAgentSession`. */
  target_id?: number | null
  target_host?: string | null
  opened_by: string | null
  closed: boolean
  at: string | null
  turns: AgentTurn[]
}

/** One thread without its turns — what a tab is drawn from.
 *
 *  The list is the ENGAGEMENT's open threads, not this browser's
 *  tabs: a thread a colleague opened is one you can pick up, which
 *  is the same reason the transcript itself lives on the server. */
export interface AgentSessionBrief {
  id: number
  project_code: string
  title: string | null
  opened_by: string | null
  closed: boolean
  at: string | null
  turn_count: number
  /** Which thread this was on the project, counting from 1 in the
   *  order they were opened — the label for one nobody has named and
   *  nobody has asked anything in. Counts closed threads, so the
   *  number does not get handed to a different conversation the
   *  moment its holder closes. */
  ordinal: number
  target_id?: number | null
  /** The per-thread approval auto-approve switch (feat-03). */
  turbo?: boolean
}

/** A pending or settled decision the interception/approval gate made. */
/** The task an approval or a rule belongs to; null for neither. */
export interface TaskRef {
  task_id: number | null
  /** The first line of its goal. */
  task_name: string | null
  /** "Project", a host, or host:port/protocol. */
  task_scope: string | null
  task_open: boolean | null
}

/** What an AI task asks a person. */
export interface TaskQuestion {
  id: number
  project_code: string
  task_id: number
  task_name: string
  task_scope: string
  /** The minion or planner that asked; null for the task itself. */
  asked_by: string | null
  question: string
  options: string[]
  asked_at: string
  /** When it is told to decide by itself. */
  decides_at: string | null
  /** An API key's or an MCP client's answer, which only a person can send. */
  draft: string | null
  draft_by: string | null
  can_answer: boolean
}

export interface WaitingApproval extends ApprovalRow {
  /** Null for a call made outside any project. */
  project_code: string | null
  /** A task on one target (session) or across the project (mission), a
   *  chat thread, a call with no thread (an MCP client's or Slack's), or a proof script. */
  source: 'session' | 'mission' | 'chat' | 'tool' | 'proof'
  source_id: number | null
  title: string | null
  can_decide: boolean
}

export interface NewApprovalRule {
  name: string
  pattern_type: 'string' | 'regex' | 'argv_prefix'
  pattern: string
  effect: 'require' | 'deny'
}

export interface ApprovalRule extends TaskRef, Omit<NewApprovalRule, 'effect' | 'pattern_type'> {
  id: number
  /** `allow`, matched by `tool`, is only ever for one task. */
  effect: NewApprovalRule['effect'] | 'allow'
  pattern_type: NewApprovalRule['pattern_type'] | 'tool'
  scope: 'project' | 'site' | 'task'
  /** Null for a rule on every project. */
  project_code: string | null
  enabled: boolean
  /** Why it cannot be evaluated. On, it makes every call wait. */
  problem: string | null
  can_edit: boolean
  created_by: string | null
}

export interface ApprovalRow extends TaskRef {
  id: number
  session_id: number | null
  tool_name: string
  subject: string
  command: string | null
  rule_id: number | null
  rule_name: string | null
  status: 'pending' | 'approved' | 'denied'
  decided_by: string | null
  decided_by_user: string | null
  decided_at: string | null
  note: string | null
  requested_at: string | null
  /** What the call would do, where the call alone does not say it. */
  preview: string | null
  /** What the person deciding must hold. */
  min_role: 'user' | 'admin' | 'site'
}

/** One LLM call the in-product agent made, with what it cost.
 *
 *  One row per model call -- the chat assistant, the remediation and
 *  PoC workers, the Slack bot -- not per HTTP round-trip: `turns`
 *  counts the round-trips a single call made, and the token figures are
 *  the sum across them, normalised across providers. This is the data
 *  a budget (feat-02) enforces its caps against. */
export interface LlmCall {
  id: number
  project_id: number | null
  session_id: number | null
  user_id: number | null
  /** chat | remediation | poc | slack — which task the call served. */
  kind: string
  /** The task's subject, e.g. `vuln:123`. */
  label: string | null
  provider: string
  model: string
  prompt_tokens: number
  completion_tokens: number
  cache_read_tokens: number
  cache_write_tokens: number
  total_tokens: number
  turns: number
  stop_reason: string | null
  duration_ms: number | null
  started_at: string | null
  created_at: string
  connection: string | null
  cost: number | null
}

/** A project's spend, totalled the way a budget reads it. */
export interface JobGoal {
  id: number
  title: string
  status: 'open' | 'met' | 'dropped'
  evidence: string | null
  set_by: string
  met_by: string | null
}

export interface Job {
  id: number
  project_code: string
  type: string
  status: 'queued' | 'running' | 'sleeping' | 'waiting_approval' | 'waiting_answer' | 'paused'
    | 'completed' | 'failed' | 'cancelled'
  title: string
  target: string | null
  ghost: string | null
  connection: string | null
  model: string | null
  waiting_for: string | null
  wake_at: string | null
  paused_by: string | null
  tokens: number
  cost: number
  queued_at: string
  started_at: string | null
  finished_at: string | null
  mission_id: number | null
  goals_open: number
  goals_met: number
  leases: Array<{ target: string; expires_at: string }>
}

export interface JobDetail extends Job {
  role: string | null
  brief: Record<string, unknown> | null
  result: Record<string, unknown> | null
  steer: string | null
  goals: JobGoal[]
}

export interface JobPage {
  items: Job[]
  total: number
  counts: Record<string, number>
  running: number
  max_parallel: number
}

export interface LlmConnection {
  id: number
  name: string
  provider: 'anthropic' | 'openai' | 'local'
  model: string
  enabled: boolean
  base_url: string | null
  token_set: boolean
  price_in: number | null
  price_out: number | null
  projects_pinned: number
}

export interface LlmConnectionIn {
  name: string
  provider: LlmConnection['provider']
  model: string
  base_url?: string | null
  token?: string
  enabled?: boolean
  price_in?: number | null
  price_out?: number | null
}

export interface LlmUsagePart {
  role: string
  /** text | thinking | tool_call | tool_result | note */
  type: string
  name: string | null
  text: string
}

export interface LlmUsageContent {
  id: number
  recorded: boolean
  withheld: string | null
  truncated: boolean
  system: string
  input: LlmUsagePart[]
  output: LlmUsagePart[]
}

export interface LlmUsageSummary {
  total: {
    calls: number; turns: number
    prompt_tokens: number; completion_tokens: number
    cache_read_tokens: number; cache_write_tokens: number
    total_tokens: number
  }
  by_kind: Array<{ kind: string; calls: number; total_tokens: number }>
}

export interface AgentReply {
  text: string; provider: string; model: string
  steps: AgentStep[]; stop_reason: string
  usage: Record<string, number>; history: unknown[]
  /** Which thread it landed in. Null only in the all-engagements
   *  mode, which has no single project to own a thread. Needed when
   *  the first message of a project opens one: that is the only way
   *  the client learns the id it must then address. */
  session_id: number | null
}
export interface LintFinding {
  line: number; rule: string; severity: 'error' | 'warning'
  excerpt: string; message: string
}
export interface LintResult {
  ok: boolean; errors: number; warnings: number; findings: LintFinding[]
}
/** An attachment on a report revision. `storage` is per FILE, because
 *  "the blobs are encrypted" is a claim that has to be true of each one. */
export interface ReportFile {
  id: number; path: string; kind: 'image' | 'evidence' | 'companion'
  mime: string; size: number; caption: string | null; sha256: string
  storage: 'encrypted' | 'plain'
}
/** A customer-facing report, under a pinned pack revision.
 *
 *  `share_state` is DERIVED by the server from the newest share event
 *  against the current revision — never a stored column — so "changed
 *  since shared" cannot go stale when somebody saves. */
export interface Report {
  id: number; project_code: string; title: string; revision: number
  number: number | null; position: number | null; severity: string | null
  targets: ReportTarget[]
  share_state: '' | 'shared' | 'changed'
  approved: boolean; reviewed_by: string | null; reviewed_at: string | null
  review_state: 'pending' | 'approved' | 'revoked'
  shared_with_customer: boolean
  pack_revision_id: number | null; pack_name: string | null
  author: string | null; created_by: string | null
  created_at: string; updated_at: string; archived_at: string | null
  files: number; characters: number
  lint_errors: number; lint_warnings: number
  lint_checked_at: string | null; last_shared_at: string | null
  legacy: boolean
}
export interface ReportTarget { id: number | null; label: string }
/** A selection to make many reports from. An empty selector is no restriction. */
export interface BulkReportIn {
  pack_revision_id: number; finding_ids: number[]; severities: string[]; target_ids: number[]
  group_by?: BulkGroup; draft: boolean; title?: string; markdown?: string; text?: string
  confirm_count?: number
}
export type BulkGroup = 'finding' | 'target' | 'all'
export interface BulkPreview {
  count: number; findings: number; targets: number; excluded_dismissed: number
  group_by: BulkGroup; by_severity: Record<string, number>; sample_titles: string[]
  confirm_required: boolean; confirm_above: number; max_reports: number
}
export interface BulkJob {
  job_id: string; status: 'running' | 'done' | 'stopped'; total: number; report_ids: number[]
  failures: { title: string; error: string }[]; stopped_reason: string | null
}
export interface ReportDetail extends Report {
  markdown: string; lint: LintResult; files_detail: ReportFile[]
}
export interface ReportRevision {
  id: number; revision: number; title: string; sha256: string
  pack_revision_id: number | null; pack_name: string | null
  author: string | null; source: string; change_note: string | null
  created_at: string; files: ReportFile[]
}
export interface ReportEvent {
  id: number; kind: string; revision: number | null; actor: string | null
  recipient: string | null; channel: string | null; at: string
  detail: string | null
}
export interface PackDoc { path: string; text: string }
export interface PackManifest {
  summary: string; kinds: string[]; required_sections: string[]
  severities: Record<string, string>; language: string; spelling: string
  rules: Record<string, unknown>
}
export interface ReportPack {
  id: number; slug: string; name: string; builtin: boolean
  project_code: string | null; archived_at: string | null
  latest_revision_id: number | null; latest_revision: number | null
  usage: number; created_at: string; updated_at: string
}
export interface PackDetail extends ReportPack {
  manifest: PackManifest; documents: PackDoc[]; lint: LintResult
}
export interface PackRevision {
  id: number; revision: number; sha256: string; note: string | null
  author: string | null; created_at: string; manifest: PackManifest
}
export interface StarterPack {
  id?: number; slug: string; name: string; seeded: boolean
  latest_revision_id: number | null; latest_revision?: number
  summary: string; required_sections?: string[]
}
export interface PackUsage {
  report_id: number; title: string; project_id: number
  pack_revision: number; latest: number | null; behind: boolean
}
/** Whether the Slack listener is actually up. "Configured" and
 *  "connected" are different claims, and the gap between them is where
 *  the problems live. */
export interface SlackBotStatus {
  enabled: boolean
  configured: boolean
  connected: boolean
  detail: string | null
  mode: 'socket' | 'http'
}

export interface RemediationStatus {
  enabled: boolean; configured: boolean
  min_severity: string; delay_seconds: number
  running: boolean; last_outcome: string | null
  pending: number; written_by_agent: number; from_scanner: number
  gave_up: number
  by_severity: Record<string, number>
  /** Rough wall-clock for the backlog; a local model is far slower. */
  estimate: string | null
}
export interface UnknownHost {
  host: string; ip: string | null
  services: number; web: number; vulns: number
  credentials: number; implants: number; notes: number
  total: number
}
export interface HostDecision { action: 'add' | 'map' | 'reject'; target?: string }

/** A Ghost instance. Bound to exactly one project, for its whole life. */
/** A task as the tasks table shows it. Distinct from `GhostTask`,
 *  which is the per-agent record: this one carries the pooled tasks
 *  no agent owns, and the words an operator reads rather than the
 *  words the column stores. */
export interface GhostTaskRow {
  id: number
  kind: string
  subject: string
  /** awaiting | in progress | cancelling | complete | not tested |
   *  failed | cancelled. What an operator reading a table means by the
   *  stored queued/claimed/running/done/not_tested/failed/cancelled. `cancelling` is a
   *  running task an operator has asked to stop, until its ghost
   *  reports it stopped. */
  state: string
  raw_status: string
  agent_id: number | null
  agent_name: string | null
  attempts: number
  created_at: string | null
  started_at: string | null
  finished_at: string | null
  /** Why it failed, or why it went back in the queue. Empty on a task
   *  that behaved. */
  notes: string | null
  requested_by: string | null
  /** True when the task has tool output stored. The table shows flags
   *  only; clicking a completed row opens the detail endpoint for the
   *  body itself. */
  has_output: boolean
  /** What the importer will parse this as, or null when there is no
   *  importable scan file (a poc, a lookup, ...). */
  import_as: string | null
  /** critical | high | normal | low. Every critical task goes out
   *  before any high one, and so on down. `launch` is a task someone
   *  pressed "launch now" on: above every band, not one you can pick. */
  priority: ShownPriority
  /** Place in its own queue (one agent's, or the pool), 1 = next. Null
   *  once it is no longer waiting. The server computes it with the
   *  dispatcher's own ordering. */
  queue_rank: number | null
  /** Place within its band of that queue, and the band's size: what
   *  "already at the top / bottom" is measured against. */
  band_rank: number | null
  band_size: number | null
  /** Sorts every waiting task on the project into dispatch order. */
  queue_order: number | null
  /** When an operator asked this running task to stop, and when its
   *  ghost said it had heard. Null on anything nobody cancelled. */
  cancel_requested_at?: string | null
  cancel_acked_at?: string | null
}

/** What cancelling a task did: removed it from the queue (`queued` ->
 *  `cancelled`), or asked its ghost to stop it (`running` ->
 *  `cancelling`). */
export interface TaskCancelled {
  ok: boolean
  task_id: number
  was: 'queued' | 'running'
  state: 'cancelled' | 'cancelling'
  note: string
}

/** One task with its raw tool output and import result. The tasks table
 *  lists flags only; this is what the modal shows when a completed row
 *  is clicked. */
/** The four bands, highest first. The order is the dispatch order. */
export const TASK_PRIORITIES = ['critical', 'high', 'normal', 'low'] as const
export type TaskPriority = typeof TASK_PRIORITIES[number]
/** Every level a task can be shown at, highest first: "launch now"
 *  ranks above critical but is set by launching, not by picking it. */
export const TASK_PRIORITY_DISPLAY = ['launch', ...TASK_PRIORITIES] as const
export type ShownPriority = typeof TASK_PRIORITY_DISPLAY[number]
export type QueueMove = 'top' | 'up' | 'down' | 'bottom'

export interface GhostTaskDetail extends GhostTaskRow {
  /** The tool's actual output, as delivered by the agent. Can be several
   *  megabytes on a large scan. */
  output: string
  /** What the importer made of it, or null when the task has not been
   *  imported yet (still running, failed before delivery, ...). An error
   *  result — a document that could not be filed at all — parses to
   *  `{"error": ...}`. */
  import_result: ImportResult | { error: string } | null
}

export interface GhostDebugLine {
  id: number
  agent_id: number
  agent: string
  at: string | null
  line: string
}

export interface GhostDebugOut {
  lines: GhostDebugLine[]
  /** Names of the agents currently collecting. An agent absent from
   *  this list has no lines because it was never asked for any —
   *  which looks identical to a quiet agent and is not the same. */
  debugging: string[]
  keep: number
}

/** One line in a ghost's timeline (the `/api/ghosts/:id/log` feed). */
export interface GhostLogEntry {
  id: number
  at: string | null
  action: string
  username: string | null
  /** True when the ghost itself wrote the line (it enrolled, registered,
   *  rotated its IP, returned a result); false when an operator did
   *  something to it (created, paused, resumed, killed). */
  by_ghost: boolean
  detail: string | null
}

export interface GhostAgent {
  /** False when the ghost says it cannot bind below 1024, so 443 and
   *  80 will fail. `null` means it has not told us — warning on null
   *  would warn about ghosts that are fine. */
  can_bind_privileged?: boolean | null
  bind_note?: string | null
  /** Whether this ghost will open an interactive login shell on its own
   *  box. null means it has not said (a build older than the feature);
   *  the terminal is offered only on true, so a ghost that cannot serve
   *  one is not offered one that never connects. */
  host_shell?: boolean | null
  /** What its public address is called, from a public resolver. */
  public_name?: string | null
  public_name_note?: string | null
  id: number
  project_code: string
  name: string
  status: string
  /** Whether an operator has told this ghost to stop accepting work.
   *  Separate from `status`, which stays `online`: a paused ghost is
   *  reachable and healthy, just parked — handed nothing new until it
   *  is resumed. */
  paused?: boolean
  /** When it was paused, for a "paused 10m ago" tooltip. null unless
   *  `paused`. */
  paused_at?: string | null
  /** Whether this ghost serves the static "Welcome to Oddjob" decoy
   *  page, and on which port. On by default at 9443 so a subdomain
   *  takeover of a freshly-acquired address can be proved at once. */
  welcome_enabled?: boolean
  welcome_port?: number
  /** Whether this ghost's egress IP is ON HOLD — forbidden from
   *  rotating. Set automatically when a subdomain takeover is confirmed
   *  so the evidence is not moved out from under the finding; cleared
   *  only by an operator via "Clear IP Hold". `ip_hold_reason` says
   *  why, for the tooltip and the banner. */
  ip_hold?: boolean
  ip_hold_at?: string | null
  ip_hold_reason?: string | null
  /** Whether this ghost is shipping its own log back right now. */
  debug?: boolean
  platform: string | null
  arch: string | null
  version: string | null
  hostname: string | null
  privileged: boolean
  /** Whether this ghost will carry proxied browser traffic. Off
   *  unless somebody turned it on, per ghost. */
  proxy_enabled: boolean
  /** Whether its tunnel is up right now. Not stored anywhere — a
   *  tunnel is only true while its socket is, so this is false
   *  after a server restart until the ghost redials. */
  proxy_connected: boolean
  /** The ghost's OWN switch (`--proxy` / `GHOST_PROXY`), as it last
   *  reported it. null: it has never said — a build older than the
   *  tunnel client, which will not dial whatever Oddjob says. */
  proxy_allowed: boolean | null
  tools: Record<string, string>
  call_in_url: string | null
  last_seen: string | null
  /** Where the connection arrived from — the last hop, not the agent. */
  last_ip: string | null
  /** What the agent decided its host can run at once, and why. Null
   *  until it has reported. */
  capacity: number | null
  capacity_reason: string | null
  /** Live pressure fractions in [0,1]. -1 means unmeasurable. */
  cpu_idle: number | null
  mem_free: number | null
  disk_free: number | null
  /** Recent readings for charts: newest last, max 60 entries. */
  pressure_history: Array<{ t: string; cpu: number; mem: number; disk: number }>
  /** The effective limit: the operator's per-ghost override if set,
   *  otherwise the agent's own assessment, with the project ceiling
   *  on top of either. What the dispatcher honours. */
  max_parallel: number
  /** The operator's number for this one ghost, null when the agent is
   *  deciding. Separate from `max_parallel`, which is the result —
   *  they differ whenever the project ceiling is the binding one, and
   *  a box showing 5 when somebody typed 8 is how a control stops
   *  being trusted. */
  parallel_override: number | null
  /** What is executing right now — the work, not just a count. */
  running: Array<{
    id: number; kind: string; subject: string; started_at: string | null
  }>
  /** The agent's own answer for its internet-facing address. */
  outbound_ip: string | null
  /** Whether its IPv6 works, proven by a connection. Null from a Ghost too
   *  old to say; it gets no IPv6-only work either. */
  ipv6_ok: boolean | null
  outbound_ipv6: string | null
  ipv6_note: string | null
  /** How it got there: public-service, host-route,
   *  container-host-netns, container-internal, interface, unknown.
   *  Null from a Ghost too old to say. The six are not
   *  interchangeable — `container-internal` is a private address that
   *  will appear in nobody's logs — and they are all the same shape,
   *  so the label is the only thing that tells them apart. */
  outbound_ip_source: string | null
  /** Which lookup failed, what the address is not. Prose. */
  outbound_ip_note: string | null
  interfaces: string[]
  /** The OS of the machine underneath, where it differs from
   *  `platform`. A Linux container on WSL2 on Windows Server is
   *  platform=linux, host_platform=windows. Null means undetermined,
   *  which is not the same as linux. */
  host_platform: string | null
  /** The evidence, so the claim above can be checked. */
  host_platform_source: string | null
  /** The container runtime it is inside, null if none was detected.
   *  Not finding a marker is not proof there is no container. */
  container: string | null
  queued_tasks: number
  /** Taken by the agent and in flight, as distinct from waiting. */
  running_tasks: number
  /** Finished successfully. */
  completed_tasks: number
  /** Finished and did not. An agent with no completions and forty
   *  failures is broken, not idle. */
  failed_tasks: number
  connection_mode: string
  target_os: string | null
  priority: number
  regions: string[]
  /** Empty means this ghost takes work anywhere, the default. */
  scan_countries: string[]
  /** It has completed the identity exchange. */
  has_identity: boolean
  /** Its payload is encrypted end to end. False means results reach
   *  Oddjob protected only by whatever TLS is in between. */
  sealed: boolean
  /** Enrolled, token still good, has never connected. */
  enrolled_pending: boolean
  created_at: string | null
  /** Set only for a Ghost Oddjob provisioned in the cloud. A
   *  hand-deployed ghost has no account and every cloud_* is null. */
  cloud_account_id?: number | null
  /** True for a Ghost the autoscaler launched, false for a hand-provisioned
   *  or manually enrolled one — distinguishes "AWS Autoscale" from "AWS". */
  autoscaled?: boolean
  cloud_instance_id?: string | null
  cloud_region?: string | null
  cloud_provider?: CloudProvider | null
  cloud_state?: CloudState | null
  /** The provider's last word when something went wrong. Prose. */
  cloud_note?: string | null
  /** Elastic IP allocations EC2 would not release; the server's sweep retries them. */
  cloud_eip_leaked?: string[]
  cloud_ip_cycled_at?: string | null
  cloud_ip_cycles?: number
  /** False on a cloud ghost with no Elastic IP bound: it is on its
   *  instance's auto-assigned public IP (the quota was full) and rotation
   *  will try to allocate one. Null for a hand-deployed ghost. */
  cloud_has_eip?: boolean | null
  /** Scheduled IP cycles failed in a row; rotation backs off on them. */
  cloud_cycle_failures?: number
  cloud_cycle_failed_at?: string | null
  /** Set on a cloud ghost still awaiting first contact ten minutes after
   *  launch: it is almost certainly never going to connect. Says what to
   *  check. Null otherwise. */
  cloud_hint?: string | null
  /** Hosts refusing this ghost right now (open, within the cooldown) —
   *  what the dispatcher is steering work away from. */
  active_blocks?: GhostBlock[]
}
export type CloudState =
  'provisioning' | 'running' | 'cycling' | 'error' | 'terminating' | 'terminated'
/** One target host refusing one ghost, from the ghost's own baseline. */
export interface GhostBlock {
  host: string
  /** The product that refused it ("Cloudflare", …); null when the
   *  signal was a status pattern rather than a fingerprinted page. */
  waf: string | null
  status: number | null
  /** "was 200, now 403×7" — the baseline the ghost is asserting. */
  evidence: string | null
  hits: number
  first_seen: string | null
  last_seen: string | null
}
export type CloudScope = 'site' | 'project'
export type CloudProvider = 'aws' | 'digitalocean' | 'gcp' | 'azure'
export interface CloudTestIn {
  access_key_id?: string
  secret_key?: string
  region?: string
  tenant_id?: string
  subscription_id?: string
  gcp_project?: string
}

/** GET /api/ghosts/cloud/effective: what a provision for this project
 *  would launch on -- its own account, else the site's, else nothing.
 *  Readable at `user`; carries no credential at all. */
export interface CloudEffective {
  configured: boolean
  scope: CloudScope | null
  provider?: CloudProvider | null
  /** Every provider with an account in force for this project. */
  providers?: { provider: CloudProvider; name: string; scope: CloudScope; region: string }[]
  region: string | null
  instance_type: string | null
  ghost_memory_limit_mib: number | null
  effective_server_url: string | null
  server_url_problem: string | null
  ghost_insecure: boolean
  max_instances: number | null
  /** On that account: for the site account, across every project. */
  live_instances: number | null
  /** False: a secret must be re-entered before anything can launch. */
  usable: boolean
  /** Autoscaling: grow and shrink the effective account's fleet to the
   *  work. These mirror the fields on the account the provision would use
   *  (project override, else site), so the Ghosts page can show and edit
   *  autoscaling without reading the credential-bearing account. */
  autoscale_enabled: boolean
  autoscale_min: number
  /** null = no limit of its own (the Elastic-IP headroom still caps it). */
  autoscale_max: number | null
  /** Regions autoscaling may launch into; empty = every enabled region. */
  autoscale_regions: string[]
}

/** One recommended instance size, filtered to regions that actually offer
 *  it, with a fit note computed from what the live fleet is using. */
export interface CloudInstanceType {
  instance_type: string
  vcpu: number
  mem_gib: number
  /** Of the regions asked about, the ones AWS offers this type in. */
  offered_regions: string[]
  /** A short human note on how it fits current fleet pressure. */
  fit: string
}
/** GET /api/ghosts/cloud/instance-types: the recommended sizes that every
 *  selected region can launch, best first. `note` explains a thin or
 *  empty list (e.g. offerings could not be read). */
export interface CloudInstanceTypes {
  types: CloudInstanceType[]
  note?: string | null
}
/** GET autoscale-policy: how a fleet is autoscaled over every cloud the
 *  project can use, and how that is going. Carries no credential. */
export interface AutoscalePolicy {
  /** "accounts": no policy yet; each account's own older settings apply. */
  source: 'project' | 'site' | 'accounts'
  site_default: boolean
  /** Clouds being sized separately (older settings), when more than one is. */
  separate_fleets: number
  enabled: boolean
  mode: 'auto' | 'manual'
  /** The whole fleet, over every cloud. */
  min: number
  max: number | null
  hours: number
  recycle_stale: boolean
  clouds: AutoscaleCloud[]
  /** Autoscaled ghosts working or being launched. */
  size: number
  server_url_problem: string | null
  warning: string | null
  prices: { as_of: string; reference: Record<string, string>; note: string }
  decisions: AutoscaleDecision[]
}
export interface AutoscaleCloud {
  provider: CloudProvider
  name: string
  scope: CloudScope | null
  configured: boolean
  usable: boolean
  enabled: boolean
  /** Why it is not in use, when it is not. */
  note: string | null
  share: number
  cap: number | null
  regions: string[]
  region: string | null
  instance_type: string | null
  /** Set for this fleet; null means the account's own. */
  own_instance_type: string | null
  account_cap: number | null
  account_live: number
  actual: number
  /** Null in automatic mode, which has no fixed target per cloud. */
  target: number | null
  draining: number
  launching: boolean
  by_hand: number
  blocked: string | null
  behind: string | null
  /** Waiting after a failed launch, until `retry_at`. */
  waiting: boolean
  retry_at: string | null
  /** An estimate from list prices, or null when none is known. */
  usd_per_hour: number | null
}
export interface AutoscaleDecision {
  at: string
  action: 'launch' | 'launching' | 'failed' | 'drain' | 'wait'
  provider: CloudProvider | null
  region: string | null
  reason: string
}
/** PUT autoscale-policy. What is left out keeps its value. */
export interface AutoscalePolicyIn {
  enabled?: boolean
  mode?: 'auto' | 'manual'
  min?: number
  max?: number | null
  hours?: number
  clouds?: {
    provider: CloudProvider; enabled?: boolean; share?: number
    cap?: number | null; regions?: string[]; instance_type?: string | null
  }[]
}

/** A cloud account, site-wide or one engagement's. The secret never comes back — only
 *  whether one is on file and openable. */
export interface CloudAccount {
  /** "site": the site-wide account; "project": one engagement's own. */
  scope: CloudScope
  provider: string
  tenant_id?: string | null
  subscription_id?: string | null
  gcp_project?: string | null
  access_key_id: string | null
  /** False with an access key present means re-enter the secret. */
  secret_set: boolean
  region: string
  instance_type: string
  ami_id: string | null
  subnet_id: string | null
  security_group_id: string | null
  key_name: string | null
  ghost_image: string
  server_url: string | null
  /** Provisioned ghosts skip TLS verification (self-signed Oddjob). */
  ghost_insecure: boolean
  /** A scoped watchtower keeps each provisioned ghost on the newest image. */
  ghost_auto_update: boolean
  ghost_ipv6: boolean
  ghost_memory_limit_mib: number | null
  max_instances: number
  /** Minutes between scheduled IP rotations; 0 = off. */
  rotate_minutes: number
  /** Autoscaling: grow and shrink the fleet to the work. Off by default. */
  autoscale_enabled: boolean
  /** Scale up when a project's remaining work would take longer than this. */
  autoscale_hours: number
  /** Regions autoscaling may launch into; empty = every enabled region. */
  autoscale_regions: string[]
  /** Fleet kept per project: at least this many (never below 1). */
  autoscale_min: number
  /** At most this many, or null for no limit of its own. */
  autoscale_max: number | null
  /** Ghosts this account currently has launched. */
  live_instances: number
  /** The URL a provision made now would hand its ghosts. */
  effective_server_url?: string | null
  /** Why a provision made now would be refused over that URL, or null. */
  server_url_problem?: string | null
}
/** What a PUT sends. `secret_key` is write-only: omit to keep the one
 *  on file, send a value to replace it. */
export interface CloudAccountIn {
  tenant_id?: string | null
  subscription_id?: string | null
  gcp_project?: string | null
  access_key_id?: string | null
  secret_key?: string | null
  region?: string
  instance_type?: string
  ami_id?: string | null
  subnet_id?: string | null
  security_group_id?: string | null
  key_name?: string | null
  ghost_image?: string
  server_url?: string | null
  ghost_insecure?: boolean
  ghost_auto_update?: boolean
  ghost_ipv6?: boolean
  ghost_memory_limit_mib?: number | null
  max_instances?: number
  rotate_minutes?: number
  autoscale_enabled?: boolean
  autoscale_hours?: number
  autoscale_regions?: string[]
  autoscale_min?: number
  autoscale_max?: number | null
}
/** POST /api/ghosts/cloud/test: who the key is, or why AWS refused it. */
export interface CloudAccessTest {
  ok: boolean
  region: string
  account?: string
  arn?: string
  user_id?: string
  error_code?: string
  message?: string
  /** Elastic IP quota in the region, when the policy lets it be read. */
  eip_quota?: number
  eip_in_use?: number
  eip_room?: number
  eip_note?: string
  /** The server URL ghosts would dial, probed from this server with TLS
   *  verified as the ghosts would (per ghost_insecure). Absent with no
   *  saved account. */
  server_url?: string
  server_url_explicit?: boolean
  ghost_insecure?: boolean
  server_reachable?: boolean
  server_error?: string | null
  server_status?: number
  /** https only: whether the certificate verifies. null = undetermined. */
  cert_verifies?: boolean | null
}

/** GET /api/ghosts/cloud/eip-headroom: Elastic IP room in the account's
 *  region. `in_use`/`free` are null when the addresses could not be
 *  counted; `quota_source` "assumed" means the AWS default stands in. */
export interface CloudEipHeadroom {
  region: string
  in_use: number | null
  quota: number
  quota_source: 'applied' | 'default' | 'assumed'
  free: number | null
  note: string | null
}
/** One entry of GET /api/ghosts/cloud/regions: a region's headroom, with
 *  `error` set when its addresses could not be counted or it did not
 *  answer in time (the headroom fields may then be absent). */
export interface CloudRegionHeadroom extends Partial<CloudEipHeadroom> {
  region: string
  error?: string
}
/** GET /api/ghosts/cloud/regions: every region the effective account can
 *  launch in. `listed` false means DescribeRegions was refused (or failed)
 *  and only the default region is offered; `note` says why. */
export interface CloudRegions {
  default_region: string
  listed: boolean
  note: string | null
  cached?: boolean
  regions: CloudRegionHeadroom[]
}
export interface CloudProvisionResult {
  ok: boolean
  launched: number
  failed: number
  /** The region the ghosts were launched in. */
  region?: string
  /** What the launched ghosts were told to dial, and whether they verify. */
  server_url: string
  ghost_insecure: boolean
  /** Which account it launched on. */
  scope?: CloudScope
  /** Set when the launch went ahead but something is worth saying -- a
   *  certificate this server could not verify, say. */
  warning?: string | null
  agents: Array<{ id: number; name: string; state: string | null
                  ip: string | null; note: string | null; has_eip?: boolean }>
}
/** Shown once, at enrollment. None of it is recoverable afterwards. */
export interface AgentEnrolled {
  agent: GhostAgent
  callback_key: string
  call_in_key: string
  /** One-time. The agent trades it for a keypair it generates itself. */
  enroll_token: string
  enroll_expires_at: string
  /** This Oddjob's public key. The agent pins it, so it will only ever
   *  take tasking from this instance. */
  server_public_key: string
}
export interface GhostRouting {
  mode: 'mesh' | 'primary' | 'geo'
  /** Who is serving right now in primary mode. Derived from live
   *  heartbeats — an observation, not a setting. */
  current_primary: number | null
  current_primary_name: string | null
  eligible: number
  unassigned_tasks: number
  /** What the fleet is doing now and what it got through in the last
   *  hour. A queue depth alone cannot say whether anything is
   *  happening — these turn a number into a direction. */
  running_tasks: number
  completed_last_hour: number
  /** The engagement's ceiling on simultaneous tasks per agent. An
   *  agent's own assessment of its host still applies; the lower of
   *  the two is what runs. */
  max_parallel: number
  /** ISO 3166-1 alpha-2 codes this engagement may test. Empty means
   *  everywhere, which is the default. */
  scan_countries: string[]
  /** Per-kind ceilings PER GHOST, {kind: n}: no ghost runs more than n
   *  of that kind at once. For a kind whose memory a slot does not
   *  describe -- nuclei_dast grows to 600 MB. Empty is none. */
  kind_limits: Record<string, number>
  /** Whether the country gate can answer at all: false when
   *  geolocation is off or no GeoLite2 database is on disk. The
   *  controls are disabled rather than offered and silently ignored. */
  geoip_available: boolean
}
export interface GhostTask {
  id: number
  agent_id: number
  project_code: string
  kind: string
  args: Record<string, unknown>
  status: string
  summary: string | null
  exit_code: number | null
  error: string | null
  import_as: string | null
  import_result: ImportResult | null
  created_at: string | null
  started_at: string | null
  finished_at: string | null
}
export const GHOST_KINDS = ['nmap', 'masscan', 'amass', 'gobuster', 'nuclei',
  'httpx', 'nslookup', 'reverse_ip'] as const
export interface WebPacket {
  id: number; url: string; method: string | null; status_code: number | null
  host: string
  request: string | null; response: string | null
  /** The capture was cut at the import cap; this is not the whole thing. */
  truncated: boolean
  sources: string | null; notes: string | null
  /** What a probe measured about this exchange with no column of its
   *  own (httpx: body/header hashes, line/word counts, response time,
   *  redirect chain, CPEs, ...). Empty when nothing was measured. */
  extra?: Record<string, unknown>
  /** The picture a ghost took of this URL, if one is on file.
   *  Metadata only — the image is its own request. */
  screenshot: WebShot | null
}

/** A stored screenshot, minus the bytes. */
export interface WebShot {
  id: number
  url: string
  /** Where the browser ended up, when it is not where it was sent. */
  final_url: string | null
  status_code: number | null
  title: string | null
  width: number | null
  height: number | null
  bytes: number
  sha256: string | null
  /** When the shutter went, not when the row was written. A picture
   *  is only as good as its date. */
  captured_at: string | null
  sources: string | null
}

/** Where the PNG itself lives. Fetched by the browser with the
 *  session cookie, like any other same-origin image. */
export const screenshotUrl = (id: number) =>
  `/api/web/screenshots/${id}/image`

/** A URL, standing for every exchange recorded against it. */
export interface WebGroup extends WebAddress {
  hits: number
  methods: string[]
  statuses: number[]
}

/** One endpoint, compared across two identities. `bucket` says which of
 *  the three it fell into; `web_id_a` / `web_id_b` link to the evidence
 *  exchange for each identity. */
export interface IdentityDiffItem {
  method: string
  url: string
  path: string
  status_a: number | null
  status_b: number | null
  web_id_a: number
  web_id_b: number
  bucket: 'same' | 'different' | 'gated'
  note: string
}

/** The result of an identity diff: three buckets plus the overlap the
 *  comparison was drawn from. */
export interface IdentityDiff {
  project_code: string
  host: string
  identity_a: string
  identity_b: string
  same: IdentityDiffItem[]
  different: IdentityDiffItem[]
  gated: IdentityDiffItem[]
  compared: number
  only_a: number
  only_b: number
}

/** Where a replayed request went, and — once the ghost reports — what
 *  came back.
 *
 *  The POST answers the first half only. A replay leaves from a ghost
 *  inside the client's estate, never from the Oddjob server, so at the
 *  moment Send is pressed there is a task waiting for an agent and no
 *  response yet. `replayStatus` fills in the rest. */
export interface ReplayResult {
  task_id: number
  /** Which ghost. Part of the result: the egress address the packet
   *  leaves from is the whole reason this is not sent from the server. */
  agent: string
  agent_id: number
  /** idle | busy | absent — how far ahead of it the queue was. */
  dispatch: string
  /** queued | claimed | running | done | failed | cancelled */
  state: string
  note: string
  web: WebAddress | null
  status_code: number | null
  elapsed_ms: number
  error: string | null
}

/** Everything /api/web and /api/web/grouped accept. Named rather than
 *  inlined because referring to it as `Parameters<typeof api.web>[0]`
 *  from inside `api` is circular, and TypeScript resolves the whole
 *  object to `{}` when it is — which shows up as unrelated errors in
 *  completely different files. */
/** One page of findings, asked for the way the grid is showing them.
 *
 *  Mirrors `WebQuery`, because the two endpoints now take the same
 *  wire contract and a second shape for the same idea is how they
 *  drift. */
export interface VulnQuery {
  project?: string; host?: string; q?: string
  severity?: string; title?: string
  sort?: string; order?: 'asc' | 'desc'
  filters?: string; logic?: 'and' | 'or'
  limit?: number; offset?: number
}

export interface WebQuery {
  project?: string; host?: string; q?: string; crawled?: boolean
  /** Who FOUND the URL, as opposed to `crawled`, which is whether we
   *  fetched it. `discovery` means content discovery found it and no
   *  crawler did — the unlinked paths, which is most of what gobuster
   *  is for and which no amount of crawling would turn up. */
  found_by?: 'crawl' | 'discovery'
  status_code?: number; status_in?: string; scheme?: string
  /** Only pages that carry a login form, as the server's login
   *  detector marks them (an `<input type=password>`, a login-intent
   *  form, an SSO button). True filters to those; left out, every page
   *  is in play. Drives the Web page's "Login Forms" tab. */
  login?: boolean
  sort?: string; order?: 'asc' | 'desc'
  filters?: string; logic?: 'and' | 'or'
  limit?: number; offset?: number
}

/** One discovered-but-not-a-target asset — an FQDN, IP or cloud
 *  identifier a scan turned up that is NOT an in-scope target. The
 *  "Collateral Damage" tab on Targets. `barred` is the server's live
 *  scope verdict: true means the asset matched an explicit
 *  out-of-scope rule, false means it is merely outside the in-scope
 *  list. A value that became in-scope is dropped by the server, so it
 *  never appears here. */
export type CollateralKind = 'fqdn' | 'ip' | 'cloud'
export interface Collateral {
  id: number
  kind: CollateralKind
  value: string
  provider: string | null
  /** The raw discovery channel (reverse_ip, nslookup, dnsx, asset). */
  source: string
  /** That channel in words, for the "where found" column. */
  source_label: string
  reason: string | null
  barred: boolean
  /** The name or IP it was seen next to, when a DNS lookup found it. */
  seen_near: string | null
  page_url: string | null
  file_path: string | null
  asset_url: string | null
  task_id: number | null
  /** Whether the evidence endpoint has something to open for this row. */
  has_evidence: boolean
  first_seen: string
  last_seen: string
  /** 0 when only a person has named it. */
  times_seen: number
  /** Set when a person moved it here; `target_host` is the target it still is. */
  moved_at: string | null
  moved_by: string | null
  moved_reason: string | null
  target_host: string | null
  vulns: number
}
/** Names moved, and why each of the others was not. */
export interface CollateralMove { moved: string[]; refused: Record<string, string> }
/** The evidence behind one collateral row, fetched on demand when the
 *  operator clicks its provenance. `text` is the DNS answer blob or the
 *  slice of the page asset that named it; `match_text` is the span to
 *  highlight within it. `evidence_kind` is `none` when nothing is
 *  stored to open. */
export interface CollateralEvidence {
  source_label: string
  evidence_kind: 'dns' | 'asset' | 'none'
  text: string | null
  match_text: string | null
  page_url: string | null
  file_path: string | null
  asset_url: string | null
}
export interface CollateralQuery {
  project?: string; q?: string; kind?: CollateralKind
  sort?: string; order?: 'asc' | 'desc'; limit?: number; offset?: number
}

export interface ImportFormat { name: string; label: string }
export interface ImportResult {
  project: string; format: string; tool: string; command: string | null
  hosts_seen: number
  targets_created: number; targets_updated: number
  services_created: number; services_updated: number
  services_unknown: number
  vulns_created: number; vulns_updated: number
  urls_created: number; urls_updated: number
  /** True when strict mode found hosts the project does not have. Nothing
   *  was written; decide and post again. */
  needs_decision: boolean
  unknown_hosts: UnknownHost[]
  rejected_hosts: Record<string, number>
  mapped_hosts: Record<string, string>
  created_hosts: string[]
  credentials_created: number
  implants_created: number; implants_updated: number
  hosts_flagged: number
  scripts_captured: number; notes_recorded: number
  /**
   * Set when a document with real size in it parsed to nothing at all.
   * "Found nothing" and "could not read it" are different answers;
   * this is the one that is usually a changed output format rather
   * than a clean estate.
   */
  parsed_nothing?: string | null
  errors: string[]
  /** Present when the server is holding the file for a decision. */
  upload_id?: string | null
  /** Present when the import was queued rather than run inline. */
  job_id?: number | null
}

/** A background import. Outlives the page that started it. */
export interface ImportJob {
  id: number
  project: string
  filename: string
  format: string
  status: 'queued' | 'running' | 'done' | 'failed'
  rows_done: number
  rows_total: number | null
  hosts_seen: number
  error: string | null
  result: ImportResult | null
  started_at: string | null
  finished_at: string | null
  created_at: string | null
}
export interface Implant {
  id: number; target_id: number; host: string; project_code: string
  framework: string; implant_id: string
  listener: string | null; user: string | null; domain: string | null
  process: string | null; pid: number | null; arch: string | null
  /** unknown | low | medium | high | system */
  integrity: string | null
  internal_ip: string | null; external_ip: string | null; os: string | null
  first_seen: string | null; last_seen: string | null
  active: boolean | null; note: string | null
  extra: Record<string, unknown>
  created_at: string; updated_at: string
}
export interface TimelineEvent {
  id: number; target_id: number; at: string; kind: string
  summary: string; detail: string | null
  actor: string | null; source: string | null
}
/** One attempt against a target, and how it went. See backend app/logbook.py. */
export type LogbookOutcome = 'success' | 'failure' | 'partial' | 'inconclusive' | 'info'
export const LOGBOOK_OUTCOMES: LogbookOutcome[] =
  ['success', 'failure', 'partial', 'inconclusive', 'info']
export const LOGBOOK_SOURCES = ['manual', 'assistant', 'mcp', 'ghost', 'system'] as const
export interface LogbookEntry {
  id: number; target_id: number; host: string | null; project: string | null
  created_at: string; updated_at: string
  author_user_id: number | null; source: string; actor: string | null
  action: string; outcome: LogbookOutcome; technique: string | null
  detail: string | null
  hands_on_minutes: number | null
  port: number | null; url: string | null; web_id: number | null
  task_id: number | null; vuln_id: number | null; poc_id: number | null
  tags: string[]
  /** Written by the code that ran the attempt (a PoC run, a replay). */
  automatic: boolean
  /** Author with user, or an admin of the engagement. Decided server-side. */
  can_edit: boolean
}
export interface LogbookPage extends Page<LogbookEntry> { counts?: Record<string, number> }
export interface LogbookFilters {
  outcome?: string; source?: string; technique?: string; q?: string; host?: string
}
export interface LogbookWrite {
  action?: string; outcome?: LogbookOutcome; technique?: string | null
  hands_on_minutes?: number | null
  detail?: string | null; tags?: string[]; port?: number | null; url?: string | null
}
export interface PublicDefaults {
  slack_channel_prefix: string
  slack_default_private: boolean
}
export interface TestResult {
  ok: boolean; detail: string
  /** Proof of a pass, bound to the exact values tested. Present on success. */
  token?: string | null
}
export interface SelectableUser { id: number; username: string; full_name: string | null }
export interface Acl {
  id: number; project_code: string; role: string
  username: string | null; group: string | null
}

export interface ScopeEntry {
  id: number; kind: 'cidr' | 'ipv4' | 'ipv6' | 'fqdn'; value: string
  included: boolean; notes: string | null
  /** An FQDN entry whose zone comes with it. Always false on the other
   *  kinds — a wildcard already says it and a range has no subdomains. */
  include_subdomains: boolean
}
export interface Contact {
  id?: number; name: string; email?: string | null; phone?: string | null
  title?: string | null; primary_contact?: boolean; notes?: string | null
}
export interface ProjectCreated {
  project: Project
  scope: ScopeEntry[]
  contacts: Contact[]
  members: Acl[]
  scope_errors: string[]
  member_errors: string[]
}

export interface Group { id: number; name: string; description: string | null }
export interface User {
  id: number; username: string; email: string | null; full_name: string | null
  avatar_url: string | null
  /** Offered as the default when joining an engagement that uses Slack.
   *  Stored bare, without the @. */
  slack_handle: string | null
  is_site_admin: boolean; is_active: boolean
  /** Which sign-in methods actually work for this account. */
  has_password: boolean; has_google: boolean
  /** When this account last signed in. `null` means it never has,
   *  which is what an invited account looks like until the link is
   *  used -- and the only state in which an invite makes sense. */
  last_login_at: string | null
  groups: Group[]; created_at: string
}
export interface Me { user: User; projects: Record<string, string> }

export interface Stats {
  projects: number; targets: number; hacked: number; services: number
  open_ports: number; vulns: number; by_severity: Record<string, number>; pocs: number
}

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message) }
}

export async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { Accept: 'application/json', 'Content-Type': 'application/json', ...init?.headers },
    credentials: 'same-origin',   // the login cookie is httpOnly
  })
  if (!res.ok) {
    // Surface the server's own `detail` — "user required on FALCON-1; you
    // have readonly" is actionable in a way that "403" is not.
    let msg = `${res.status} ${res.statusText}`
    try {
      const b = await res.json()
      if (b?.detail) msg = typeof b.detail === 'string' ? b.detail : JSON.stringify(b.detail)
    } catch { /* non-JSON body; keep the status line */ }
    throw new ApiError(res.status, msg)
  }
  return res.status === 204 ? (undefined as T) : (res.json() as Promise<T>)
}

const qs = (o: Record<string, unknown>) => {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(o)) if (v !== undefined && v !== null && v !== '') p.set(k, String(v))
  const s = p.toString()
  return s ? `?${s}` : ''
}

export interface SkillRow {
  slug: string; name: string; category: string; description: string
  roe_tier: string | null; triggers: string[]; keywords: string[]; ghost_tasks: string[]
  custom: boolean; for_agent: boolean; for_mcp: boolean
}
export interface SkillDetail {
  slug: string; name: string; category: string; description: string
  roe_tier: string | null; ghost_tasks: string[]; files: string[]; custom: boolean
}
export interface SkillStats {
  skills: number; calls: number; unused: string[]
  ranking: { slug: string; calls: number; last: string }[]
  missed: { slug: string; calls: number }[]
  recent: { slug: string; via: string; found: boolean; at: string; project: string | null }[]
}

export interface MissionIn {
  goal: string
  max_turns: number
  max_minutes: number
  max_tokens: number
}

export interface Mission {
  id: number
  thread: number
  goal: string
  status: 'proposed' | 'queued' | 'running' | 'waiting' | 'paused' | 'done' | 'stopped' | 'exhausted'
    | 'failed' | 'denied'
  reason: string | null
  report: string | null
  active: boolean
  /** The thread is still the mission's to write, so chat is refused. */
  writing: boolean
  owner: string | null
  turns_used: number
  max_turns: number
  tokens_used: number
  /** 0: no limit. */
  max_tokens: number
  waiting_on: number
  deadline: string
  created_at: string
  /** When the newest stored turn started; it moves when a reply lands. */
  last_turn_at: string | null
  finished_at: string | null
  /** Distinct targets its scans named, and findings filed by or from it. */
  scanned: number
  findings: number
  critical: number
  high: number
  project_code: string
  /** `mission` across the project, `session` on one target or service. */
  kind: 'mission' | 'session'
  target: string | null
  service_port: number | null
  service_protocol: string | null
  /** "Project", a host, or host:port/protocol. */
  scope: string
  /** Not finished. `active` leaves out one that has not started. */
  open: boolean
  /** Its status as the AI work queue says it. */
  state: Job['status']
  /** Its place among queued work, when it is. */
  queue_place: number | null
  /** A person (`owner`) or the Agentic testing standing order. */
  started_by: 'person' | 'standing_order'
  passes: number
  pass_no: number
  approvals_waiting: number
  /** Ended with so little done that its target does not count as tested. */
  incomplete: boolean
  retry_of: number | null
  /** The next task on the same target or service. */
  next_task: number | null
  /** Who or what let a task on one target start. */
  approved_by: string | null
  /** When it got its place, for a task on one target. */
  started_at: string | null
  blocked_since: string | null
  last_error: string | null
  last_error_at: string | null
}

/** What a task on one target is started with. */
export interface TargetTaskIn {
  host: string
  port?: number
  protocol?: string
  goal: string
  max_turns: number
  max_minutes: number
  /** 0: no limit. */
  max_tokens: number
  passes: number
}

/** One AI job of a task. */
export interface MissionAgent {
  /** Null until the task has been queued. */
  job_id: number | null
  role: 'orchestrator' | 'planner' | 'minion'
  title: string
  status: Job['status']
  reason: string | null
  /** Its conversation; null when it has none. */
  thread: number | null
  turns: number
  /** Fresh input; what came from the cache is apart. */
  tokens_in: number
  tokens_cached: number
  tokens_out: number
  started_at: string | null
  finished_at: string | null
}

export interface MissionTarget {
  host: string
  added: boolean
  findings: number
  done: string[]
  waiting: number
  failed: number
  last_at: string | null
}

export interface MissionRetest {
  id: number
  vuln_id: number
  host: string
  finding: string
  severity: string
  verdict: string | null
  retested_at: string | null
}

export interface MissionEvents {
  items: {
    at: string
    kind: 'status' | 'approval' | 'model' | 'task' | 'control'
    job_id: number | null
    role: MissionAgent['role']
    text: string
  }[]
  truncated: boolean
}

export interface MissionDetail extends Mission {
  tasks: {
    id: number; kind: string; status: string; targets: string[]
    created_at: string; finished_at: string | null
  }[]
  finding_list: { id: number; title: string; severity: string; host: string }[]
  found_hosts: string[]
  /** Each pass that was ended. One that did nothing new was asked for again. */
  pass_log: { n: number; summary: string; counted: boolean; at: string }[]
}

export interface MissionWarnings { automation: string[]; shared_targets: number }

const autoscalePolicyUrl = (project?: string) => (project
  ? '/api/ghosts/cloud/autoscale-policy' + qs({ project })
  : '/api/site/cloud/autoscale-policy')

export const api = {
  // auth
  setupRequired: () => req<{ setup_required: boolean }>('/api/auth/setup-required'),
  setup: (b: { username: string; password: string; email?: string }) =>
    req<{ user: User }>('/api/auth/setup', { method: 'POST', body: JSON.stringify(b) }),
  login: (username: string, password: string) =>
    req<{ user: User }>('/api/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) }),
  logout: () => req<void>('/api/auth/logout', { method: 'POST' }),
  me: () => req<Me>('/api/auth/me'),

  // data — `project` is the code; omitted means every project you can see
  projects: () => req<Page<Project>>('/api/projects' + qs({ limit: 1000 })),
  projectsPage: (limit: number, offset: number) =>
    req<Page<Project>>('/api/projects' + qs({ limit, offset })),

  /** One project, for the views that need its settings rather than the
   *  whole list — the standing-orders bar reads this so a toggle shows
   *  what the server holds and not what the browser last sent. */
  project: (code: string) =>
    req<Project>(`/api/projects/${encodeURIComponent(code)}`),

  /** Hosts this project has never run nmap or masscan against.
   *  "Never tasked", not "has no ports" — see the endpoint. */
  /** Hosts that still owe a scan.
   *
   *  With no `technique` this is the old question: never tasked with
   *  nmap or masscan at all. With one it becomes "has THIS technique
   *  run, on these ports", and `gaps` carries the per-host remainder
   *  as an nmap spec — so the caller queues the gap rather than the
   *  whole range again. See app/portcoverage.py for the ordering that
   *  decides when one technique makes another redundant. */
  /** Cloud providers an engagement may be authorised against.
   *  Approving one adds its domains to the in-scope list; it does not
   *  widen scope to every tenant there, and no provider zone is ever
   *  enumerated regardless. */
  /** Third-party scripts, stylesheets and fonts the project's pages
   *  pull in. Dependencies, not addresses — the host serving them is
   *  usually a CDN and is barred as a target. */
  webAssets: (project: string, thirdParty?: boolean, contains?: string) =>
    req<{ items: WebAsset[]; total: number; third_party: number
          versioned: number; hosts: number; pages: number
          refs: { asset_id: number; page: string }[] }>(
      '/api/web/assets' + qs({ project,
        third_party: thirdParty === undefined ? undefined : String(thirdParty),
        // Matched against the FILE, in the database. The rows that
        // come back still carry no body — searching the contents and
        // showing the contents are different things, and shipping
        // every bundle to the browser to filter a table would be
        // tens of megabytes to render a column of filenames.
        contains: contains?.trim() || undefined })),

  /** Capture labels present on a target, for the identity-diff selectors.
   *
   *  An "identity" is a source label on the stored exchanges
   *  (`replay:<who>`, `proxy`, a tool name, or the capture extension's
   *  per-identity tag). Reads `sources` only — never a body. */
  identityLabels: (project: string, host: string) =>
    req<{ project_code: string; host: string
          identities: Array<{ label: string; exchanges: number }> }>(
      '/api/identity-diff/identities' + qs({ project, host })),

  /** Diff a target's captures across two identities.
   *
   *  `same` is the bucket a tester reads first: the server returned the
   *  same object to both identities regardless of who asked — the
   *  signature of a broken object-level authorization. Each item links
   *  to its evidence exchange on either side (`web_id_a` / `web_id_b`,
   *  opened via the packet view). */
  identityDiff: (project: string, host: string,
                 identityA: string, identityB: string) =>
    req<IdentityDiff>('/api/identity-diff'
      + qs({ project, host, identity_a: identityA, identity_b: identityB })),

  /** One asset WITH the file itself.
   *
   *  Separate from the listing because `body` is the largest text the
   *  database holds; it is fetched when something actually asks to
   *  read it, which is one asset at a time. */
  webAsset: (id: number) =>
    req<WebAsset & {
      body: string; truncated: boolean
      /** What the scanners found IN this asset. `line` comes from the
       *  stored finding position where there is one, which is what
       *  lets the viewer scroll to it rather than hand back the whole
       *  bundle. */
      findings: Array<{
        id: number; title: string; severity: string
        scanner: string | null; external_id: string | null
        status: string; triage: string
        line: number | null; path: string | null
      }>
    }>(`/api/web/assets/${id}`),

  /** Grep the bundles whose bytes were actually pulled back.
   *
   *  `searched` is how many bodies there were to look at, which is
   *  the difference between "nothing matched" and "nothing has ever
   *  been fetched" — and the second is the default state, because
   *  fetching is opt-in per crawl. */
  searchAssets: (project: string, q: string,
                 mode: 'text' | 'secrets' = 'text') =>
    req<{
      mode: string; q: string; matches: number
      searched: number; stored: number; truncated: boolean
      assets: Array<{
        asset_id: number; url: string; host: string | null
        third_party: boolean; name: string | null; bytes: number | null
        capped: boolean
        hits: Array<{ offset: number; snippet: string; rule: string
                      confidence: string }>
      }>
    }>('/api/web/assets/search' + qs({ project, q, mode })),

  /** Subjects httpx or nuclei has not been pointed at yet.
   *
   *  `takes` is 'host' or 'url' and is not cosmetic: httpx probes a
   *  host to find what answers, nuclei needs a URL to request. */
  probePending: (project: string, tool: 'httpx' | 'nuclei',
                 kitchenSink = false) =>
    req<{ tool: string; subjects: string[]; count: number
          out_of_scope: number; considered: number
          takes: 'host' | 'url'; kitchen_sink: boolean; repeats: number }>(
      '/api/targets/probe-pending'
      + qs({ project, tool,
             kitchen_sink: kitchenSink ? 'true' : undefined })),

  cloudProviders: () =>
    req<{ key: string; name: string; domains: string[] }[]>('/api/projects/clouds'),
  /** URLs that still owe web discovery, and which kinds each owes.
   *  A URL and not a host: neither katana nor gobuster can be pointed
   *  at a bare hostname. */
  webPending: (project: string, mode: string, kitchenSink = false) =>
    req<{ urls: { url: string; host: string; owes: string[] }[]
          count: number; tasks: number; out_of_scope: number
          considered: number; mode: string; kitchen_sink: boolean
          by_kind: Record<string, number>
          /** Offered tasks that have been run before. Only non-zero
           *  with `kitchenSink`, which is the only way one is
           *  offered at all. */
          repeats: number
          /** Run, but the site answers a missing page as it does a real
           *  one: neither owed nor covered. */
          not_tested?: { kind: string; subject: string; reason: string
                         partly: boolean; task_id: number }[] }>(
      '/api/targets/web-pending'
      + qs({ project, mode,
             kitchen_sink: kitchenSink ? 'true' : undefined })),

  /** `kitchenSink` drops the "never tasked" filter and returns every
   *  host the project knows, still gated and still minus mobile. */
  unscannedTargets: (project: string, technique?: string, ports?: string,
                     kitchenSink = false) =>
    req<{ hosts: string[]; count: number; out_of_scope: number
          considered: number; kitchen_sink?: boolean
          technique?: string; ports_asked?: number
          gaps?: { host: string; ports: string; count: number }[] }>(
      '/api/targets/unscanned'
      + qs({ project, technique, ports,
             kitchen_sink: kitchenSink ? 'true' : undefined })),
  createProject: (b: Record<string, unknown>) =>
    req<ProjectCreated>('/api/projects', { method: 'POST', body: JSON.stringify(b) }),
  projectScope: (project: string) =>
    req<ScopeEntry[]>(`/api/projects/${encodeURIComponent(project)}/scope`),
  projectContacts: (project: string) =>
    req<Contact[]>(`/api/projects/${encodeURIComponent(project)}/contacts`),
  /** EVERY target in the project, in one response.
   *
   *  10,340 rows and 8.3 MB on a real engagement. Nothing in the UI
   *  needs this: the grid pages, and the two callers that wanted a
   *  whole-estate list only ever read `host`, which `targetHosts`
   *  gives them for a thirtieth of the bytes.
   *
   *  Left here because the API is a public surface and a script may
   *  well want whole rows — but reach for `targetPage` or
   *  `targetHosts` from the UI. */
  targets: (project?: string) => req<Page<Target>>('/api/targets' + qs({ project, limit: 100000 })),
  /** Every host NAME in the project, sorted.
   *
   *  For the two autocompletes that need the whole estate: re-pointing
   *  a C2 session, and mapping an unknown host on import. Both read
   *  `host` and nothing else. */
  targetHosts: (project: string) =>
    req<{ hosts: string[] }>('/api/targets/hosts' + qs({ project })),
  /** The values a target column holds in this project, most common
   *  first: what a filter's picker offers. */
  targetValues: (project: string, field: 'geo_country' | 'kind' | 'color' | 'os') =>
    req<{ field: string; values: { value: string; count: number }[] }>(
      '/api/targets/values' + qs({ project, field })),
  targetWafSummary: (project: string) => req<{
    reachability: Record<TargetReachability, number>
    products: { product: string; count: number }[]
    no_product: number
  }>('/api/targets/waf-summary' + qs({ project })),

  /** This target's WAF evidence records, newest observation first.
   *
   *  Only the ones THIS engagement observed: a shared target shows each
   *  project its own, because who said a host is behind a filter and how
   *  they confirmed it is that engagement's work product. `total` is the
   *  count before the page, so a short page is never mistaken for the
   *  whole set. */
  wafObservations: (project: string, host: string,
                    p: { limit?: number; offset?: number } = {}) =>
    req<Page<WafObservation>>(
      `/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}`
      + '/waf-observations' + qs({ limit: 100, offset: 0, ...p })),
  /** Record what one endpoint did. Writing needs `user` on the project;
   *  the author and the time of writing are the server's. Nothing is
   *  probed — this is somebody's report. */
  addWafObservation: (project: string, host: string, body: WafObservationWrite) =>
    req<WafObservation>(
      `/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}`
      + '/waf-observations', { method: 'POST', body: JSON.stringify(body) }),
  /** Correct one record THIS project wrote. Only the fields sent are
   *  changed. */
  editWafObservation: (project: string, host: string, id: number,
                       body: Partial<WafObservationWrite>) =>
    req<WafObservation>(
      `/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}`
      + `/waf-observations/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  /** Withdraw one record. It stays in the timeline as a withdrawal. */
  deleteWafObservation: (project: string, host: string, id: number) =>
    req<void>(
      `/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}`
      + `/waf-observations/${id}`, { method: 'DELETE' }),

  /** Everything that happened on the engagement, newest first, in UTC.
   *  Each row's `ref` is what a click opens: a task, vuln or PoC id, a
   *  host name, a shell session or report id, by `kind`. */
  timelinePage: (o: {
    project: string; q?: string; order?: 'asc' | 'desc'
    limit?: number; offset?: number
    filters?: string; logic?: 'and' | 'or'
  }) => req<Page<TimelineItem>>('/api/timeline' + qs({ limit: 100, ...o })),

  // ---- free-text tags on targets/vulns/services (backend/app/tags.py) ----
  /** Every tag in use in this engagement, with how many of each type
   *  carry it. `type` narrows the counts and `q` the names. The Targets
   *  grid reads this for the Tags column's filter picker and for the
   *  add-tag autocomplete, so an operator reuses a tag rather than
   *  minting a near-duplicate. */
  listTags: (project: string, type?: TagType, q?: string) =>
    req<TagCount[]>('/api/tags' + qs({ project, type, q })),
  /** The tags on a whole page of rows, keyed by id — one call, not one
   *  `/on` per row. A row with no tags is absent from the map. */
  tagsMap: (project: string, type: TagType, ids: number[]) =>
    req<Record<string, string[]>>(
      '/api/tags/map' + qs({ project, type, ids: ids.join(',') })),
  /** The tags on one row. */
  tagsOn: (project: string, type: TagType, who: { id?: number; host?: string }) =>
    req<string[]>('/api/tags/on' + qs({ project, type, ...who })),
  /** Put each tag on each named row. Adding a tag a row already has is a
   *  no-op, not an error. Targets may be named by `hosts` as well as `ids`. */
  addTags: (project: string, body: TagIn) =>
    req<TagResult>('/api/tags' + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),
  /** Take each tag off each named row. */
  removeTags: (project: string, body: TagIn) =>
    req<TagResult>('/api/tags/remove' + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),
  /** One page of targets, ordered and filtered in the database. */
  targetPage: (o: {
    project?: string; q?: string; sort?: string; order?: 'asc' | 'desc'
    /** true for cloud-named rows, false to exclude them, omitted for
     *  both. The two tabs on the Targets page. */
    cloud?: boolean
    limit?: number; offset?: number
    filters?: string; logic?: 'and' | 'or'
  } = {}, signal?: AbortSignal) => req<Page<Target>>('/api/targets' + qs({ limit: 100, ...o }), { signal }),
  /** How many targets have an address and no name, and vice versa.
   *
   *  Two integers the Enumerate menu is built on. The browser used to
   *  work them out from every row in the project. */
  targetGaps: (project: string) =>
    req<{ needs_name: number; needs_address: number; needs_ports: number }>(
      '/api/targets/gaps' + qs({ project })),
  /** The gap SUBJECTS themselves, for the "all" sweeps.
   *
   *  Separate from the counts because the counts are read on every
   *  visit to the page and this is read when somebody chooses to act
   *  — a list of several thousand names, against three integers.
   *  `ports` is the hosts with no open port recorded, to rescan. */
  targetGapSubjects: (project: string, kind: 'name' | 'address' | 'ports') =>
    req<{ needs_name: number; needs_address: number; needs_ports: number
          subjects: string[] }>(
      '/api/targets/gaps' + qs({ project, subjects: kind })),

  /** A handful of targets matching what someone has typed.
   *
   *  For a picker, not a listing. `targets()` above asks for the whole
   *  project -- 10,105 rows and 8.5 MB on a real engagement -- which
   *  is fine for a grid that is going to show all of them and far too
   *  much for an autocomplete that will show ten. The search runs in
   *  the database, so what comes back is matched against every target
   *  rather than against whichever ones happened to be loaded. */
  searchTargets: (project: string | undefined, q: string, limit = 25) =>
    req<Page<Target>>('/api/targets' + qs({ project, q, limit })),
  ports: (project?: string) => req<Page<Service>>('/api/ports' + qs({ project, limit: 100000 })),
  services: (project?: string) => req<Page<Service>>('/api/services' + qs({ project, limit: 100000 })),
  servicesPage: (project: string | undefined, limit: number, offset: number) =>
    req<Page<Service>>('/api/services' + qs({ project, limit, offset })),
  /** EVERY finding, which is only ever what a rollup or an export
   *  wants. 30,207 rows and 67.3 MB on a real engagement -- see
   *  `vulnPage` for the listing. */
  vulns: (project?: string) => req<Page<Vuln>>('/api/vulns' + qs({ project, limit: 100000 })),

  /** One page of findings, paged, sorted and filtered in the database.
   *
   *  The listing used to ask for all of them and let the browser do
   *  the rest. Beyond the payload, that made the grid's own ranking a
   *  lie the moment anything was paged: a browser-side comparator
   *  orders the rows it was handed, so "worst first" meant worst of
   *  this page. Severity and the proof column are ranked in SQL now
   *  -- see SORTABLE in routers/findings.py. */
  vulnPage: (p: VulnQuery = {}) =>
    req<Page<Vuln>>('/api/vulns' + qs({ limit: 100, ...p })),
  /** One finding, with its full text and every host it appears on. */
  vuln: (id: number) => req<VulnDetail>(`/api/vulns/${id}`),
  /** The same findings rolled up two ways. Aggregated on the SERVER:
   *  a project with 23,000 findings cannot be grouped in the browser,
   *  and the rows a tab shows are a few hundred either way. The
   *  findings behind a row are fetched only when it is expanded. */
  vulnsByTarget: (project: string, o: RollupQuery = {}) =>
    req<Rollup<VulnsByTargetRow>>('/api/vulns/by-target'
      + qs({ project, ...o })),
  vulnsByTitle: (project: string, o: RollupQuery = {}) =>
    req<Rollup<VulnsByTitleRow>>('/api/vulns/by-title' + qs({ project, ...o })),
  /** The findings behind one rollup row, fetched when it is expanded.
   *  `title` is an EXACT match, not the substring `q` does: a title
   *  that merely contains this one is a different finding. */
  /** Write a proof for one finding and queue it for validation.
   *
   *  Needs BOTH halves of the agent: a model to write the template
   *  and a Ghost to run it. A 409 says which is missing — a proof
   *  that silently never validates reads the same as one that
   *  failed. */
  buildPoc: (project: string, vulnId: number) =>
    req<{ id: number; target_url: string; status: string }>(
      `/api/vulns/${vulnId}/poc` + qs({ project }), { method: 'POST' }),
  /** Ask for proofs of a whole GROUP, named the way the row that was
   *  clicked names it: a host, a title at a severity, or finding ids.
   *
   *  Returns a COUNT, not proofs. Each proof is a model call and a
   *  queued task, so four hundred of them cannot happen inside one
   *  request — the worker drains them ahead of its floor sweep and
   *  they appear over the following minutes. The caller must say so;
   *  a dialog that closed on "done" would be claiming otherwise. */
  requestPocs: (project: string, group: {
    host?: string; title?: string; severity?: string; vuln_ids?: number[]
    q?: string; filters?: string; logic?: 'and' | 'or'
    /** `exposure` (default) — the key is still served at that URL.
     *  `auth` — it still works, which can only be shown by presenting
     *  it. Only meaningful for credential findings. */
    mode?: 'exposure' | 'auth'
  }) =>
    req<{ requested: number; already_proved: number
          already_requested: number; note: string }>(
      '/api/vulns/poc/request' + qs({ project }),
      { method: 'POST', body: JSON.stringify(group) }),
  // ------------------------------------------------------------ c2
  /** Shell sessions a Ghost caught. Active by default: the question
   *  on opening the page is almost always "what can I type at now".
   *  Closed ones are never deleted — what was done on a host is part
   *  of the engagement record. */
  poc: (project: string, id: number) =>
    req<PocDetail>(`/api/pocs/${id}` + qs({ project })),
  /** Save an edited script. Refused by the same check a model's
   *  answer goes through — no interpreter in the agent image, `code`
   *  never enabled, and a template with no matcher matches nothing
   *  and would read as FIXED.
   *
   *  Saving a CHANGED script clears the verdict: what the last run
   *  said was about the script that ran. */
  savePoc: (project: string, id: number, body: {
    template: string; title?: string; target_url?: string
    language?: PocLanguage
  }) =>
    req<PocDetail>(`/api/pocs/${id}` + qs({ project }),
      { method: 'PATCH', body: JSON.stringify(body) }),
  /** Run the script that is there. Distinct from asking a model for
   *  a new one (`buildPoc`); this is the only way an edited proof
   *  ever gets a verdict. Needs a Ghost online, not a model. */
  runPoc: (project: string, id: number, url?: string) =>
    req<{ ok: boolean; id: number; target_url: string; note: string }>(
      `/api/pocs/${id}/run` + qs({ project }),
      { method: 'POST', body: JSON.stringify(url ? { url } : {}) }),
  /** Record that an operator confirmed this proof by hand — run it
   *  outside the platform (browser, staging, curl) and tell the record
   *  so. Sets exit_code=0, validated_at=now; the operator's words
   *  become the verdict. */
  /** Approve a script proof's exact text so it may run. `sha256` is
   *  the `script_sha256` that was read; a changed script is refused. */
  validation: (project: string, state: HeldState) =>
    req<ValidationStatus>('/api/validation' + qs({ project, state, limit: 500 })),
  publishHeld: (project: string, id: number) =>
    req<{ ok: boolean }>(`/api/validation/findings/${id}/publish` + qs({ project }),
      { method: 'POST' }),
  triageUntriaged: (project: string) =>
    req<{ queued: number; note: string }>('/api/validation/triage' + qs({ project }),
      { method: 'POST' }),
  approvePoc: (project: string, id: number, sha256: string) =>
    req<PocDetail>(`/api/pocs/${id}/approve` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ sha256 }) }),
  confirmPoc: (project: string, id: number, verdict: string) =>
    req<PocDetail>(`/api/pocs/${id}/confirm` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ verdict }) }),
  /** `state` is live | ended | all. `scans` includes peers
   *  identified as port scanners — they are kept either way, this
   *  only hides them. */
  c2Sessions: (project: string, state: 'live' | 'ended' | 'all' = 'live',
               scans = false, kind?: 'reverse' | 'host' | 'jail') =>
    req<C2Session[]>('/api/c2/sessions' + qs({ project, state, scans, kind })),
  /** One session's current state. What a just-opened terminal polls to
   *  watch its session flip from `pending` to `open`. */
  c2SessionMeta: (project: string, sid: number) =>
    req<C2Session>(`/api/c2/sessions/${sid}/meta` + qs({ project })),
  /** Open an interactive login shell on a Ghost's own box. Admin only.
   *  Returns the (pending) session; the Ghost opens it a beat later and
   *  the modal polls `c2SessionMeta` until it is `open`. */
  c2OpenHostShell: (project: string, agentId: number) =>
    req<C2Session>(`/api/c2/ghosts/${agentId}/shell` + qs({ project }),
      { method: 'POST' }),
  /** Open a JAILED login shell confined to one target. Admin only. The
   *  server picks a random online, shell-capable Ghost and leashes the
   *  terminal's egress to the target's addresses with an iptables rule.
   *  Returns the (pending) session, filed against the target. */
  c2OpenTargetShell: (project: string, targetId: number) =>
    req<C2Session>(`/api/c2/targets/${targetId}/shell` + qs({ project }),
      { method: 'POST' }),
  c2Listeners: (project: string) =>
    req<C2Listener[]>('/api/c2/listeners' + qs({ project })),
  /** Tell a Ghost to hold these ports. Several at once, because an
   *  operator setting up a catch opens the handful a client's egress
   *  filter is likely to allow rather than one and then another.
   *
   *  `refused` is the other half of the answer: one bad port must
   *  not refuse the rest of the form. */
  c2AddListeners: (project: string, body: {
    agent_id: number; protocol: 'tcp' | 'udp'; ports: number[]
    note?: string
  }) =>
    req<{ ok: boolean; added: number[]; refused: string[]; note: string }>(
      '/api/c2/listeners' + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),
  c2PatchListener: (project: string, id: number,
                    body: { enabled?: boolean; note?: string }) =>
    req<{ ok: boolean; enabled: boolean }>(
      `/api/c2/listeners/${id}` + qs({ project }),
      { method: 'PATCH', body: JSON.stringify(body) }),
  c2DeleteListener: (project: string, id: number) =>
    req<void>(`/api/c2/listeners/${id}` + qs({ project }),
      { method: 'DELETE' }),
  /** What was typed and what came back. `after` makes it pollable
   *  without re-sending the whole session. */
  c2Transcript: (project: string, sid: number, after = 0) =>
    req<C2Exchange[]>(`/api/c2/sessions/${sid}` + qs({ project, after })),
  /** Type at a shell. Needs `user` — this runs a command on a host in
   *  the client's estate and is audited with the command itself. */
  c2Send: (project: string, sid: number, data: string) =>
    req<{ seq: number; sent: boolean }>(
      `/api/c2/sessions/${sid}/input` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ data }) }),
  /** Synchronize the kernel PTY with xterm's sized viewport. Idempotent:
   *  a request lost during a resize drag is simply superseded by the next. */
  c2Resize: (project: string, sid: number, rows: number, cols: number) =>
    req<{ ok: boolean; rows: number; cols: number }>(
      `/api/c2/sessions/${sid}/resize` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ rows, cols }) }),
  /** Terminate a session: kills the shell on the host, not just the
   *  row. `terminated` is false when there was no route to the ghost
   *  — the row closes here and that shell, if it is still alive,
   *  stays alive. */
  c2Close: (project: string, sid: number) =>
    req<{ ok: boolean; state: string; terminated: boolean; note: string }>(
      `/api/c2/sessions/${sid}/close` + qs({ project }), { method: 'POST' }),
  /** File a session against a different host.
   *
   *  The host must already exist in the engagement — 404 otherwise.
   *  Creating one from here made a typo into a second target one
   *  character from the real one, with the evidence for one machine
   *  split across two rows. A callback still creates a target for
   *  the address it arrived from, which is what there is to move
   *  away from. */
  c2Retarget: (project: string, sid: number, host: string) =>
    req<{ ok: boolean; host: string; target_id: number }>(
      `/api/c2/sessions/${sid}/target` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ host }) }),
  c2Label: (project: string, sid: number, label: string) =>
    req<{ ok: boolean; label: string | null }>(
      `/api/c2/sessions/${sid}/label` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ label }) }),

  vulnsForHost: (project: string, host: string) =>
    req<Page<Vuln>>('/api/vulns' + qs({ project, host, limit: 500 })),
  vulnsForTitle: (project: string, title: string, severity?: string) =>
    req<Page<Vuln>>('/api/vulns'
      + qs({ project, title, severity, limit: 500 })),
  /** New since the last scan, still present, resolved — and unknown.
   *
   *  Derived on the server per request from the sweep table, so a
   *  scan that finds something again revives it with nothing to
   *  clear first. */
  vulnLifecycle: (project: string) =>
    req<VulnLifecycle>('/api/vulns/lifecycle' + qs({ project })),
  /** Exact-match service lookup — distinct from `q`, which is a substring
   *  search across every column and would also match a banner. */
  servicesWhere: (o: { project?: string; port?: number; name?: string }) =>
    req<Page<Service>>('/api/services' + qs({ ...o, limit: 100000 })),
  explore: (o: { dimension: 'port' | 'service'; value: string; project?: string; protocol?: string
                 limit_hosts?: number }) =>
    req<Explore>('/api/explore' + qs(o)),
  targetDetail: (project: string, host: string) =>
    req<TargetDetail>(`/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}/detail`),
  /** Where the project's targets came from, keyed by target id.
   *
   *  One request for a whole page of rows: the Targets view renders
   *  thousands and a fetch per row is a fetch per row. A target
   *  MISSING from the map has no recorded origin — not an origin of
   *  nowhere. */
  targetOrigins: (project?: string) =>
    req<Record<string, TargetOrigin[]>>('/api/targets/origins' + qs({ project })),
  stats: (project?: string) => req<Stats>('/api/stats' + qs({ project })),

  credentials: (project?: string) =>
    req<Page<Credential>>('/api/credentials' + qs({ project, limit: 100000 })),
  // Provisioned test accounts: these UI calls never return a value or cookie.
  testAccounts: (project: string, search?: string) =>
    req<TestAccount[]>('/api/credentials/accounts' + qs({ project, q: search })),
  accountRecordings: (project: string, accountId: number, limit: number, offset: number, signal?: AbortSignal) =>
    req<AccountRecordingsPage>('/api/credentials/accounts/recordings' + qs({ project, account_id: accountId, limit, offset }), { signal }),
  // Sensitive result. Call only from the mounted trace viewer, outside the query cache.
  getRecordingTrace: (project: string, id: number, signal: AbortSignal) =>
    req<AccountRecording & { trace: RecordingTrace }>(`/api/credentials/accounts/recordings/${id}` + qs({ project }),
      { signal, cache: 'no-store' }),
  prepareRecordedSignIn: (project: string, id: number, account: Pick<TestAccount, 'id' | 'label'>) =>
    req<SignInPreparation>(`/api/credentials/accounts/recordings/${id}/signin` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ auto: true, account_id: account.id, label: account.label }) }),
  reviewRecordedSignIn: (project: string, id: number) =>
    req<SignInReview>(`/api/credentials/accounts/recordings/${id}/review` + qs({ project }),
      { method: 'POST', body: '{}', cache: 'no-store' }),
  testReviewedSignIn: (project: string, id: number, steps: SignInTraceStep[]) =>
    req<SignInPreparation>(`/api/credentials/accounts/recordings/${id}/signin` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ steps }) }),
  /** Open a recording job. Refuses (409) with a sentence when there is no
   *  blob key to seal with, or no Ghost that could run a browser.
   *
   *  `allow_invalid_tls` is the operator's explicit choice for THIS
   *  recording's origin, and is sent on every call so a server that
   *  requires it never sees an ambiguous request. It is not a session or
   *  site setting — an account carries its own (see `setAccountTls`). */
  startRecording: (project: string, body: {
    origin: string
    kind: 'signup' | 'signin'
    label: string
    account_id?: number
    allow_invalid_tls: boolean
  }) =>
    req<RecordingStarted>('/api/credentials/accounts/record' + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),
  /** Per-account certificate handling. `false` restores normal
   *  verification; the account metadata comes back so the row updates
   *  without a refetch that could race another operator's edit.
   *
   *  409 while a recording or a replay is using the account. */
  setAccountTls: (project: string, accountId: number, allow: boolean) =>
    req<TestAccount>(
      `/api/credentials/accounts/${accountId}/tls` + qs({ project }),
      { method: 'PATCH', body: JSON.stringify({ allow_invalid_tls: allow }) }),
  /** Ask for a fresh session: replays the recorded sign-in on a Ghost.
   *  Returns the queued AgentTask's id. */
  renewTestSession: (project: string, accountId: number) =>
    req<{ task_id: number; account: TestAccount }>(
      `/api/credentials/accounts/${accountId}/renew` + qs({ project }),
      { method: 'POST' }),
  retireTestAccount: (project: string, accountId: number) =>
    req<TestAccount>(
      `/api/credentials/accounts/${accountId}/retire` + qs({ project }),
      { method: 'POST' }),
  deleteTestAccount: (project: string, accountId: number) =>
    req<void>(`/api/credentials/accounts/${accountId}` + qs({ project }),
      { method: 'DELETE' }),

  createCredential: (project: string, body: Record<string, unknown>) =>
    req<Credential>('/api/credentials' + qs({ project }), { method: 'POST', body: JSON.stringify(body) }),
  assignTargetCredentials: (project: string, host: string, credentialIds: number[]) =>
    req<Credential[]>(
      `/api/credentials/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}`,
      { method: 'PUT', body: JSON.stringify({ credential_ids: credentialIds }) }),

  /** The same set of credentials for many targets, in one request. */
  assignManyTargetCredentials: (project: string, hosts: string[], credentialIds: number[]) =>
    req<{ changed: number; results: { host: string; result: string; error?: string | null }[] }>(
      `/api/credentials/targets?project=${encodeURIComponent(project)}`,
      { method: 'PUT', body: JSON.stringify({ hosts, credential_ids: credentialIds }) }),

  createTarget: (project: string, body: Record<string, unknown>) =>
    req<Target>('/api/targets' + qs({ project }), { method: 'POST', body: JSON.stringify(body) }),
  createService: (project: string, body: Record<string, unknown>) =>
    req<Service>('/api/services' + qs({ project }), { method: 'POST', body: JSON.stringify(body) }),
  createVuln: (project: string, body: Record<string, unknown>) =>
    req<Vuln>('/api/vulns' + qs({ project }), { method: 'POST', body: JSON.stringify(body) }),

  bulkDelete: (kind: EntityKind, ids: number[]) =>
    req<BulkOpResult>('/api/bulk/delete', { method: 'POST', body: JSON.stringify({ kind, ids }) }),
  bulkPatch: (kind: EntityKind, ids: number[], fields: Record<string, unknown>) =>
    req<BulkOpResult>('/api/bulk/patch', { method: 'POST', body: JSON.stringify({ kind, ids, fields }) }),

  runAction: (serviceId: number, kind: string) =>
    req<Action>(`/api/services/${serviceId}/actions`, { method: 'POST', body: JSON.stringify({ kind }) }),
  actions: (serviceId?: number) =>
    req<Page<Action>>('/api/actions' + qs({ service_id: serviceId, limit: 200 })),

  timeline: (project: string, host: string, kind?: string) =>
    req<Page<TimelineEvent>>(
      `/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}/timeline`
      + qs({ kind, limit: 200 })),
  addTimelineNote: (project: string, host: string, body: Record<string, unknown>) =>
    req<TimelineEvent>(
      `/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}/timeline`,
      { method: 'POST', body: JSON.stringify(body) }),
  logbook: (project: string, host: string, f: LogbookFilters = {}) =>
    req<LogbookPage>(
      `/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}/logbook`
      + qs({ ...f, limit: 500 })),
  projectLogbook: (project: string, f: LogbookFilters = {}, limit = 200, offset = 0) =>
    req<LogbookPage>('/api/logbook' + qs({ project, ...f, limit, offset })),
  addLogbook: (project: string, host: string, body: LogbookWrite) =>
    req<LogbookEntry>(
      `/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}/logbook`,
      { method: 'POST', body: JSON.stringify(body) }),
  editLogbook: (id: number, body: LogbookWrite) =>
    req<LogbookEntry>(`/api/logbook/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteLogbook: (id: number) => req<void>(`/api/logbook/${id}`, { method: 'DELETE' }),
  importFormats: () => req<ImportFormat[]>('/api/scans/formats'),

  remediationStatus: () => req<RemediationStatus>('/api/agent/remediation'),
  slackBotStatus: () => req<SlackBotStatus>('/api/agent/slack'),

  // ---- the report store. Nothing here generates a report: a report is
  // authored, kept in revisions, and exported as a zip.
  reports: (project: string, archived = false) =>
    req<Report[]>('/api/reports' + qs({ project, archived: archived || undefined })),
  reportActivity: (project: string, limit = 60) =>
    req<ReportEvent[]>('/api/reports/activity' + qs({ project, limit })),
  createReport: (project: string, b: { title: string; pack_revision_id?: number;
                                      markdown?: string; target_ids: number[]; severity?: string | null }) =>
    req<ReportDetail>('/api/reports' + qs({ project }),
      { method: 'POST', body: JSON.stringify(b) }),
  previewReports: (project: string, b: BulkReportIn) =>
    req<BulkPreview>('/api/reports/bulk/preview' + qs({ project }),
      { method: 'POST', body: JSON.stringify(b) }),
  createReports: (project: string, b: BulkReportIn) =>
    req<BulkJob>('/api/reports/bulk' + qs({ project }),
      { method: 'POST', body: JSON.stringify(b) }),
  reportBatch: (jobId: string) => req<BulkJob>(`/api/reports/bulk/${jobId}`),
  draftReport: (project: string, b: { pack_revision_id: number; title?: string;
                                     finding_ids?: number[]; text?: string; target_ids?: number[];
                                     severity?: string | null }) =>
    req<ReportDetail>('/api/reports/draft' + qs({ project }),
      { method: 'POST', body: JSON.stringify(b) }),
  report: (id: number) => req<ReportDetail>(`/api/reports/${id}`),
  saveReport: (id: number, b: { expected_revision: number; title?: string;
                                markdown?: string; change_note?: string; target_ids?: number[];
                                severity?: string | null }) =>
    req<ReportDetail>(`/api/reports/${id}`,
      { method: 'PUT', body: JSON.stringify(b) }),
  reportRevisions: (id: number) => req<ReportRevision[]>(`/api/reports/${id}/revisions`),
  reportSnapshot: (id: number, revision: number) =>
    req<{ revision: number; title: string; markdown: string; sha256: string;
          author: string | null; change_note: string | null }>(
      `/api/reports/${id}/revisions/${revision}`),
  restoreReport: (id: number, revision: number, expected: number) =>
    req<ReportDetail>(`/api/reports/${id}/restore` + qs({ revision, expected_revision: expected }),
      { method: 'POST' }),
  /** One attachment as a Blob, for preview and for a same-origin object URL. */
  reportFileBlob: async (id: number, fileId: number) => {
    const res = await fetch(`/api/reports/${id}/files/${fileId}`, { credentials: 'same-origin' })
    if (!res.ok) throw new ApiError(res.status, `${res.status} ${res.statusText}`)
    return res.blob()
  },
  /** Upload one attachment. Multipart, so NOT via `req` — its JSON content
   *  type would break the boundary. */
  attachReportFile: async (id: number, file: File, kind: string,
                           expected: number, caption?: string) => {
    const form = new FormData()
    form.append('file', file, file.name)
    form.append('kind', kind)
    form.append('expected_revision', String(expected))
    if (caption) form.append('caption', caption)
    const res = await fetch(`/api/reports/${id}/files`, {
      method: 'POST', body: form, credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    })
    if (!res.ok) {
      let msg = `${res.status} ${res.statusText}`
      try { const b = await res.json(); if (b?.detail) msg = String(b.detail) } catch { /* keep */ }
      throw new ApiError(res.status, msg)
    }
    return res.json() as Promise<ReportFile & { revision: number }>
  },
  detachReportFile: (id: number, fileId: number, expected: number) =>
    req<void>(`/api/reports/${id}/files/${fileId}` + qs({ expected_revision: expected }),
      { method: 'DELETE' }),
  lintReport: (id: number) =>
    req<LintResult>(`/api/reports/${id}/lint`, { method: 'POST' }),
  reviewReport: (id: number, b: { approved: boolean; expected_revision: number }) =>
    req<Report>(`/api/reports/${id}/review`, { method: 'POST', body: JSON.stringify(b) }),
  shareReport: (id: number, b: { recipient?: string; channel?: string; note?: string;
                                shared?: boolean; expected_revision: number }) =>
    req<Report>(`/api/reports/${id}/share`, { method: 'POST', body: JSON.stringify(b) }),
  reportEvents: (id: number) => req<ReportEvent[]>(`/api/reports/${id}/activity`),
  archiveReport: (id: number) =>
      req<Report>(`/api/reports/${id}/archive`, { method: 'POST' }),
  moveReport: (id: number, position: number) => req<Report>(`/api/reports/${id}/move`,
    { method: 'POST', body: JSON.stringify({ position }) }),
  /** Archived reports only: revisions and files go with it. */
  deleteReport: (id: number) => req<Deleted>(`/api/reports/${id}`, { method: 'DELETE' }),
  editTimelineEntry: (project: string, id: number, body: { summary: string; detail: string | null }) =>
    req<unknown>(`/api/timeline/entries/${id}` + qs({ project }),
      { method: 'PATCH', body: JSON.stringify(body) }),
  deleteTimelineEntry: (project: string, id: number) =>
    req<void>(`/api/timeline/entries/${id}` + qs({ project }), { method: 'DELETE' }),
  unarchiveReport: (id: number) =>
    req<Report>(`/api/reports/${id}/unarchive`, { method: 'POST' }),
  upgradeReportPack: (id: number, packRevisionId: number, expected: number) =>
    req<ReportDetail>(`/api/reports/${id}/upgrade`
      + qs({ pack_revision_id: packRevisionId, expected_revision: expected }),
      { method: 'POST' }),
  blobStorage: () => req<{ encrypted: boolean; configured: boolean;
                           key_version: number | null; note: string;
                           max_upload_bytes: number; error?: string }>(
    '/api/reports/blob-storage'),
  legacyReports: (project: string) =>
    req<{ id: number; kind: string; title: string; status: string;
          created_at: string | null; finished_at: string | null;
          size_bytes: number | null; error: string | null }[]>(
      '/api/reports/legacy' + qs({ project })),

  // ---- packs
  reportPacks: (project: string | null) =>
    req<ReportPack[]>('/api/reports/packs' + qs({ project: project ?? undefined })),
  createPack: (project: string, name: string) => req<PackDetail>('/api/reports/packs' + qs({ project }),
    { method: 'POST', body: JSON.stringify({ name, documents: [] }) }),
  packStarters: () => req<StarterPack[]>('/api/reports/packs/starters'),
  reportPack: (id: number, revision?: number) =>
    req<PackDetail>(`/api/reports/packs/${id}` + qs({ revision })),
  clonePack: (id: number, b: { name?: string; project?: string }) =>
    req<ReportPack>(`/api/reports/packs/${id}/clone`,
      { method: 'POST', body: JSON.stringify(b) }),
  packHistory: (id: number) => req<PackRevision[]>(`/api/reports/packs/${id}/history`),
  packUsage: (id: number) => req<PackUsage[]>(`/api/reports/packs/${id}/usage`),
  appendPackRevision: (id: number, b: { name: string; manifest: PackManifest;
                                        documents: PackDoc[]; note?: string; expected_revision: number }) =>
    req<PackDetail>(`/api/reports/packs/${id}/revisions`,
      { method: 'POST', body: JSON.stringify(b) }),
  archivePack: (id: number) =>
    req<ReportPack>(`/api/reports/packs/${id}/archive`, { method: 'POST' }),
  importPack: (project: string | null, pack: unknown, replace = false) =>
    req<ReportPack>('/api/reports/packs/import'
      + qs({ project: project ?? undefined, replace: replace || undefined }),
      { method: 'POST', body: JSON.stringify(pack) }),
  /** A plain link: the browser downloads rather than buffering it. */
  reportZipUrl: (id: number) => `/api/reports/${id}/download`,
  reportAttachmentsZipUrl: (id: number, revision: number) =>
    `/api/reports/${id}/download` + qs({ revision, attachments_only: true }),
  reportPdfUrl: (id: number, revision?: number) => `/api/reports/${id}/pdf` + qs({ revision }),
  packExportUrl: (id: number) => `/api/reports/packs/${id}/export`,

  /** One page of web addresses, paged and searched in the database.
   *
   *  It used to pass `limit: 5000` and let the browser do the rest. For
   *  an engagement with 211,012 addresses that silently showed the
   *  first 5,000, and the search box searched only those — a URL
   *  outside the window did not exist as far as the UI was concerned.
   */
  web: (p: WebQuery = {}) =>
    req<Page<WebAddress>>('/api/web' + qs({ limit: 100, ...p })),
  /** One exchange, on demand. Never part of the listing — see WebPacket. */
  packet: (id: number) => req<WebPacket>(`/api/web/${id}/packet`),

  /** The listing, one row per URL instead of per captured exchange. */
  webGrouped: (p: WebQuery = {}) =>
    req<Page<WebGroup>>('/api/web/grouped' + qs({ limit: 100, ...p })),

  /** How many rows each `found_by` choice would show, under whatever
   *  other filters are in force. One query, so the chooser can say
   *  what it costs before it is clicked. */
  webSourceCounts: (p: WebQuery = {}) =>
    req<{ all: number; crawl: number; discovery: number }>(
      '/api/web/source-counts' + qs({ ...p })),

  /** Discovered-but-not-a-target assets (FQDN/IP/cloud) the scope
   *  refused. Drives the "Collateral Damage" tab. The server re-checks
   *  scope live, so a value that has since been taken in-scope is not
   *  returned. */
  collateral: (p: CollateralQuery = {}) =>
    req<{ items: Collateral[]; total: number }>('/api/collateral' + qs({ ...p })),

  /** The evidence behind one collateral row — the DNS answer or the
   *  page asset that named it — opened when its provenance is clicked. */
  collateralEvidence: (project: string, id: number) =>
    req<CollateralEvidence>(`/api/collateral/${id}/evidence` + qs({ project })),

  moveToCollateral: (project: string,
                     body: { hosts: string[]; reason?: string; bar?: boolean }) =>
    req<CollateralMove>('/api/collateral/move' + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),
  moveFromCollateral: (project: string, hosts: string[]) =>
    req<CollateralMove>('/api/collateral/move-back' + qs({ project }),
      { method: 'POST', body: JSON.stringify({ hosts }) }),

  /** Every exchange recorded for one URL. Drives the expanded row. */
  webByUrl: (target_id: number, url: string) =>
    req<Page<WebAddress>>('/api/web/by-url' + qs({ target_id, url, limit: 500 })),

  /** Turn SOCKS proxying on or off for one ghost. Admin only, and
   *  switching it off drops the live tunnel immediately. */
  setGhostProxy: (project: string, agentId: number, enabled: boolean) =>
    req<GhostAgent & { warning?: string | null }>(
      `/api/ghosts/${agentId}/proxy` + qs({ project }),
               { method: 'PATCH', body: JSON.stringify({ enabled }) }),

  /** Credentials issued for one ghost. Never the secrets. */
  proxyGrants: (project: string, agentId: number) =>
    req<ProxyGrant[]>(`/api/ghosts/${agentId}/proxy/grants` + qs({ project })),

  /** Issue one. The password comes back ONCE and is never retrievable. */
  newProxyGrant: (project: string, agentId: number,
                  body: { note?: string; expires_days?: number } = {}) =>
    req<{ grant: ProxyGrant; username: string; password: string }>(
      `/api/ghosts/${agentId}/proxy/grants` + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),

  /** The proxy connection log for a project, newest first. Admin,
   *  like the grants. */
  proxyConnections: (project: string, f: ProxyConnectionFilter = {}) =>
    req<ProxyConnectionPage>('/api/ghosts/proxy/connections' + qs({ project, ...f })),

  /** Attempts that belong to no project -- credentials that resolved
   *  to nothing. Site admin only. */
  proxyConnectionsUnscoped: (f: Omit<ProxyConnectionFilter, 'agent_id' | 'grant_id'> = {}) =>
    req<ProxyConnectionPage>('/api/ghosts/proxy/connections/unscoped' + qs({ ...f })),

  ghostTraffic: (project: string | undefined, f: GhostTrafficFilter = {}) =>
    req<ProxyConnectionPage>('/api/ghosts/traffic' + qs({ project, ...f })),
  ghostTrafficTargets: (project: string | undefined, f: Omit<GhostTrafficFilter, 'cursor' | 'target'> = {}) =>
    req<{ rows: GhostTrafficTarget[]; total: number; limit: number; offset: number }>(
      '/api/ghosts/traffic/targets' + qs({ project, ...f })),
  ghostTrafficConnection: (id: number, project?: string) =>
    req<ProxyConnection>(`/api/ghosts/traffic/${id}` + qs({ project })),
  ghostTrafficPolicy: (project: string) =>
    req<GhostTrafficPolicy & { revision: number }>('/api/ghosts/traffic/policy' + qs({ project })),
  setGhostTrafficPolicy: (project: string, revision: number, policy: GhostTrafficPolicy) =>
    req<GhostTrafficPolicy & { revision: number }>('/api/ghosts/traffic/policy' + qs({ project, revision }),
      { method: 'PUT', body: JSON.stringify(policy) }),

  /** Revoke one. It stops working on the next connection. */
  revokeProxyGrant: (project: string, agentId: number, grantId: number) =>
    req<ProxyGrant>(
      `/api/ghosts/${agentId}/proxy/grants/${grantId}` + qs({ project }),
      { method: 'DELETE' }),

  /** Names in this engagement pointing at something unclaimed.
   *  Reads rows already decided; it resolves nothing itself. */
  takeovers: (p: { project?: string; verdict?: string; state?: string
                   q?: string; sort?: string; order?: string
                   limit?: number; offset?: number } = {}) =>
    req<Page<Takeover>>('/api/web/takeovers' + qs({ limit: 1000, ...p })),

  /** Re-derive the table from the CNAMEs currently on record. Sends
   *  nothing anywhere — the chains are already here. */
  refreshTakeovers: (project: string) =>
    req<{ counts: Record<string, number>; total: number }>(
      '/api/web/takeovers/refresh' + qs({ project }), { method: 'POST' }),

  /** Triage one row. Only state and note — the rest is DNS. */
  updateTakeover: (id: number, project: string,
                   body: { state?: string; note?: string }) =>
    req<Takeover>(`/api/web/takeovers/${id}` + qs({ project }),
                  { method: 'PATCH', body: JSON.stringify(body) }),

  /** Queue an edited request for a ghost to send. The result is a NEW
   *  row, so the original and the edit sit side by side under the same
   *  URL — but it exists only once the ghost has reported, so this
   *  returns the task to poll with `replayStatus`.
   *
   *  No `follow_redirects`: the ghost writes the request to a socket
   *  byte for byte, and following a redirect means building a second
   *  request out of the first one's parsed fields, which is the one
   *  thing that path must not do. A 302 is the answer. */
  replay: (id: number, raw: string, opts: {
    verify_tls?: boolean; timeout?: number } = {}) =>
    req<ReplayResult>(`/api/web/${id}/replay`, {
      method: 'POST', body: JSON.stringify({ raw, ...opts }) }),
  /** Has the ghost sent it yet, and what came back. */
  replayStatus: (taskId: number) =>
    req<ReplayResult>(`/api/web/replays/${taskId}`),
  /** Whether a Web view would have anything to show here. */
  webApplicable: (project?: string) =>
    req<{ applicable: boolean; web_services: number; web_addresses: number
          web_assets: number }>(
      '/api/web/applicable' + qs({ project })),
  webStats: (project?: string) =>
    req<{ total: number; crawled: number; hosts: number
          by_status: Record<string, number> }>('/api/web/stats' + qs({ project })),

  domainRoots: (project: string) =>
    req<DomainRoot[]>('/api/domains/roots' + qs({ project })),
  enumerateDomains: (project: string, domains: string,
                     mode: 'passive' | 'active' = 'passive',
                     /** Kitchen Sink Lookup: take every hostname the
                      *  project knows, drop the addresses, and walk each
                      *  name back to its registrable domain. `rescan`
                      *  re-queues domains already handed to amass. */
                     opts: { kitchenSink?: boolean; rescan?: boolean } = {}) =>
    req<{
      queued: Array<{ domain: string; task_id: number }>
      refused: Record<string, string>
      /** Already handed to amass for this project, so not sent again.
       *  Reported rather than dropped — "queued 12, skipped 30" is the
       *  only way the operator can tell a quiet run from a broken one. */
      skipped: Array<{ domain: string; runs: number
                       last_run_at: string | null }>
      /** Over the per-submission task cap. No search row is written for
       *  these, so the next Kitchen Sink run picks them up. */
      deferred: string[]
      agents_online: number
      mode: string
      kitchen_sink: boolean
      /** How many distinct domains the request considered, before scope,
       *  skipping and the cap. */
      considered: number
    }>('/api/domains/enumerate' + qs({ project }),
      { method: 'POST',
        body: JSON.stringify({ domains, mode,
                               kitchen_sink: !!opts.kitchenSink,
                               rescan: !!opts.rescan }) }),
  promoteDomains: (project: string, ids: number[]) =>
    req<{ created: string[]; already_existed: string[] }>(
      '/api/domains/candidates/promote' + qs({ project }),
      { method: 'POST', body: JSON.stringify({ ids }) }),
  rejectDomains: (project: string, ids: number[]) =>
    req<{ rejected: string[] }>('/api/domains/candidates/reject' + qs({ project }),
      { method: 'POST', body: JSON.stringify({ ids }) }),

  /** Every task on the engagement, newest first. The per-agent list
   *  answers "what has this scanner done"; this answers "what is
   *  happening here", which is the question with a queue in it. */
  ghostTaskCounts: (project: string) =>
    req<Record<string, number>>('/api/ghosts/tasks/counts' + qs({ project })),
  ghostTasks: (project: string, page: { limit?: number; offset?: number
                                        state?: string; per_state?: number } = {}) =>
    req<GhostTaskRow[]>('/api/ghosts/tasks' + qs({ project, ...page })),

  /** One task with its raw tool output and import result. The tasks
   *  table lists flags only — `has_output`, `import_as` — because the
   *  body itself can be several megabytes and the table shows hundreds
   *  of rows at once. Clicking a completed row opens this. */
  ghostTaskDetail: (project: string, id: number) =>
    req<GhostTaskDetail>(`/api/ghosts/tasks/${id}` + qs({ project })),

  /** Put a failed task back in the queue by hand. The automatic retry
   *  stops after two; this is what happens once a person has looked. */
  retryGhostTask: (project: string, id: number) =>
    req<GhostTaskRow>(`/api/ghosts/tasks/${id}/retry` + qs({ project }),
                  { method: 'POST' }),

  /** Run the importer over a task's stored output again. In-scope hosts
   *  are auto-added; out-of-scope ones come back as a survey. Explicit
   *  decisions in the body override the auto-answer for that host. */
  reimportGhostTask: (project: string, agentId: number, taskId: number,
                      decisions?: Record<string, HostDecision>) =>
    req<ImportResult>(`/api/ghosts/${agentId}/tasks/${taskId}/import` + qs({ project }),
                  { method: 'POST', body: JSON.stringify({ decisions }) }),

  /** Everything waiting to run on this project, in dispatch order —
   *  the pool and work addressed to one agent that has not taken it.
   *  By band across the project, then the pool and each agent's queue
   *  in the order each will go out. */
  ghostQueue: (project: string) => req<Array<{
    id: number; kind: string; subject: string
    args: Record<string, unknown>
    agent_id: number | null; agent_name: string | null
    region: string | null; requested_by: string | null
    created_at: string | null; status: string
    priority: TaskPriority; queue_rank: number | null
    band_rank: number | null; band_size: number | null
    queue_order: number | null
  }>>('/api/ghosts/queue' + qs({ project })),

  /** Cancel a task. Queued, it is taken out of the queue. Running, its
   *  ghost is told on its next heartbeat and stops it gracefully
   *  (SIGTERM, then SIGKILL after 10s); the task reads `cancelling`
   *  until then and keeps whatever partial output it had, unimported.
   *  409 once it has finished. */
  cancelGhostTask: (project: string, id: number) =>
    req<TaskCancelled>(`/api/ghosts/tasks/${id}/cancel` + qs({ project }),
                       { method: 'POST' }),

  /** Give a queued task back to the pool, so any Ghost on the project can
   *  take it. 409 when it is not queued, or belongs to its Ghost. */
  unpinGhostTask: (project: string, id: number) =>
    req<{ ok: boolean; unpinned: boolean; note: string }>(
      `/api/ghosts/tasks/${id}/unpin` + qs({ project }), { method: 'POST' }),

  /** Move a queued task within its band of its own queue (one agent's,
   *  or the pool). Past the end is `moved: false`, not an error. */
  reorderGhostTask: (project: string, id: number, direction: QueueMove) =>
    req<{ ok: boolean; moved: boolean }>(
      `/api/ghosts/tasks/${id}/order` + qs({ project, direction }),
      { method: 'POST' }),

  /** Put queued tasks in a band. All or nothing: 409 if any has been
   *  taken by an agent in the meantime. */
  setGhostTasksPriority: (project: string, ids: number[], priority: TaskPriority) =>
    req<{ ok: boolean; priority: TaskPriority; changed: number[] }>(
      '/api/ghosts/tasks/priority' + qs({ project }),
      { method: 'POST', body: JSON.stringify({ ids, priority }) }),

  /** Give a queued task to the least-loaded online agent immediately. */
  launchGhostTask: (project: string, id: number) =>
    req<{ ok: boolean; agent: string; agent_id: number }>(
      `/api/ghosts/tasks/${id}/launch` + qs({ project }),
      { method: 'POST' }),

  agentStatus: (project: string) =>
    req<AgentStatus>('/api/agent/status' + qs({ project })),
  /** Ask in one thread. `thread` omitted means the newest open one,
   *  which is what a caller with no tab strip gets. */
  agentChat: (project: string, message: string, history: unknown[],
              thread?: number) =>
    req<AgentReply>('/api/agent/chat' + qs({ project, thread }),
      { method: 'POST', body: JSON.stringify({ message, history }) }),
  /** The queue of AI work, on one project or every one the caller can see. */
  jobs: (params: { project?: string | null; status?: string; type?: string; limit?: number }) =>
    req<JobPage>('/api/jobs' + qs({ ...params, project: params.project ?? undefined })),
  job: (id: number) => req<JobDetail>(`/api/jobs/${id}`),
  jobAction: (id: number, action: 'cancel' | 'pause' | 'resume' | 'retry') =>
    req<JobDetail>(`/api/jobs/${id}/${action}`, { method: 'POST', body: '{}' }),
  steerJob: (id: number, note: string) =>
    req<JobDetail>(`/api/jobs/${id}/steer`, { method: 'POST', body: JSON.stringify({ note }) }),
  addJobGoal: (id: number, title: string) =>
    req<JobDetail>(`/api/jobs/${id}/goals`, { method: 'POST', body: JSON.stringify({ title }) }),
  setJobGoal: (id: number, goal: number, status: JobGoal['status'], evidence?: string) =>
    req<JobDetail>(`/api/jobs/${id}/goals/${goal}`,
      { method: 'PATCH', body: JSON.stringify({ status, evidence }) }),
  llmConnections: () => req<LlmConnection[]>('/api/llm-connections'),
  addLlmConnection: (body: LlmConnectionIn) =>
    req<LlmConnection>('/api/llm-connections', { method: 'POST', body: JSON.stringify(body) }),
  editLlmConnection: (id: number, body: Partial<LlmConnectionIn>) =>
    req<LlmConnection>(`/api/llm-connections/${id}`,
      { method: 'PATCH', body: JSON.stringify(body) }),
  deleteLlmConnection: (id: number) =>
    req<void>(`/api/llm-connections/${id}`, { method: 'DELETE' }),
  /** This project's recent agent missions, newest first. */
  missions: (project: string, limit?: number) =>
    req<Mission[]>('/api/agent/missions' + qs({ project, limit })),
  /** Tasks across a project and on one target or service together, on one
   *  project or every one you can see. Open ones first, then the newest. */
  tasks: (opts: { project?: string | null; scope?: string; state?: string; only?: number }) =>
    req<Mission[]>('/api/agent/missions/all' + qs({ ...opts, project: opts.project ?? undefined })),
  mission: (project: string, id: number) =>
    req<MissionDetail>(`/api/agent/missions/${id}` + qs({ project })),
  missionAgents: (project: string, id: number) =>
    req<MissionAgent[]>(`/api/agent/missions/${id}/agents` + qs({ project })),
  missionTargets: (project: string, id: number) =>
    req<MissionTarget[]>(`/api/agent/missions/${id}/targets` + qs({ project })),
  missionRetests: (project: string, id: number) =>
    req<MissionRetest[]>(`/api/agent/missions/${id}/retests` + qs({ project })),
  missionEvents: (project: string, id: number) =>
    req<MissionEvents>(`/api/agent/missions/${id}/events` + qs({ project })),
  missionWarnings: (project: string) =>
    req<MissionWarnings>('/api/agent/missions/warnings' + qs({ project })),
  startMission: (project: string, body: MissionIn) =>
    req<Mission>('/api/agent/missions' + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),
  stopMission: (project: string, id: number) =>
    req<Mission>(`/api/agent/missions/${id}/stop` + qs({ project }),
      { method: 'POST', body: '{}' }),
  /** This engagement's open threads, newest activity first. Everyone
   *  on the project sees the same list. */
  agentSessions: (project: string) =>
    req<AgentSessionBrief[]>('/api/agent/sessions' + qs({ project })),
  /** What the interception/approval gate is holding (or has settled) on
   *  this engagement. Pending by default -- the queue a human works. */
  approvals: (project: string, status: 'pending' | 'approved' | 'denied'
              | 'all' = 'pending') =>
    req<ApprovalRow[]>('/api/approvals' + qs({ project, status })),
  /** Everything waiting for a person, on every project you can see. */
  /** What one task and its minions asked, decided or not, newest first. */
  taskApprovals: (project: string, task: number) =>
    req<ApprovalRow[]>('/api/approvals' + qs({ project, task, status: 'all', limit: 500 })),
  waitingApprovals: () => req<WaitingApproval[]>('/api/approvals/waiting'),
  /** Open ones: a task's, or without one every one you can see. */
  questions: (project?: string, task?: number) =>
    req<TaskQuestion[]>('/api/questions' + qs({ project, task })),
  answerQuestion: (project: string, id: number, answer: string) =>
    req<TaskQuestion>(`/api/questions/${id}/answer` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ answer }) }),
  dismissQuestion: (project: string, id: number) =>
    req<TaskQuestion>(`/api/questions/${id}/dismiss` + qs({ project }), { method: 'POST' }),
  unlinkTraffic: (vuln: number, web: number) =>
    req<FindingExchange[]>(`/api/vulns/${vuln}/traffic/${web}`, { method: 'DELETE' }),
  /** Questions of AI tasks included. */
  waitingApprovalCount: () => req<{ count: number }>('/api/approvals/waiting/count'),
  /** Each id is checked against its own project; see `results`. */
  decideApprovals: (ids: number[], decision: 'approve' | 'deny') =>
    req<{ decided: number; results: { id: number; ok: boolean; error: string | null }[] }>(
      '/api/approvals/bulk', { method: 'POST', body: JSON.stringify({ ids, decision }) }),
  /** A project's rules and the site-wide ones; without a project, every
   *  project's you can see. */
  approvalRules: (project: string | null) =>
    req<ApprovalRule[]>('/api/approval-rules' + qs({ project: project ?? undefined })),
  /** Without a project the rule is site-wide, which takes a site admin. */
  createApprovalRule: (rule: NewApprovalRule, project: string | null) =>
    req<ApprovalRule>('/api/approval-rules' + qs({ project: project ?? undefined }), {
      method: 'POST', body: JSON.stringify({ ...rule, scope: project ? 'project' : 'site' }) }),
  switchApprovalRule: (id: number, enabled: boolean) =>
    req<ApprovalRule>(`/api/approval-rules/${id}`, {
      method: 'PATCH', body: JSON.stringify({ enabled }) }),
  deleteApprovalRule: (id: number) =>
    req<{ ok: boolean }>(`/api/approval-rules/${id}`, { method: 'DELETE' }),
  /** Start a task on one host, or (with `port`) on one service of it. It
   *  waits for the same approval as one the standing order opens -- a 409
   *  means it was refused (off, out of scope, scans not finished, one of
   *  this scope already open), never that it is waiting. */
  startTargetTask: (project: string, body: TargetTaskIn) =>
    req<{ id: number }>('/api/agentic-sessions' + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),
  /** Approve or deny a held action. Stamps it decided_by=human. */
  decideApproval: (project: string, id: number,
                   decision: 'approve' | 'deny', note?: string) =>
    req<ApprovalRow>(`/api/approvals/${id}/decide` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ decision, note }) }),
  /** Approve it, and let its task make calls like it until the task ends. */
  allowForTask: (project: string, id: number) =>
    req<ApprovalRow>(`/api/approvals/${id}/decide` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ decision: 'approve', for_task: true }) }),
  /** Turn a thread's auto-approve switch on or off. Per thread, and it
   *  never overrides a deny rule. */
  setTurbo: (project: string, thread: number, turbo: boolean) =>
    req<{ ok: boolean; thread: number; turbo: boolean }>(
      '/api/approvals/turbo' + qs({ project, thread }),
      { method: 'POST', body: JSON.stringify({ turbo }) }),
  /** Every LLM call this engagement made, newest first. `thread` limits
   *  it to one conversation, `kind` to one task kind. The call-log
   *  feat-08 exposes -- what each model call cost, on what model, when. */
  agentUsage: (project: string, opts?: { thread?: number; kind?: string
                                         limit?: number; offset?: number }) =>
    req<LlmCall[]>('/api/agent/usage'
                   + qs({ project, ...opts })),
  /** What one call was sent and answered. Needs `user` on the project. */
  agentUsageCall: (project: string, id: number) =>
    req<LlmUsageContent>(`/api/agent/usage/${id}` + qs({ project })),
  /** This engagement's spend, totalled -- the shape a budget reads.
   *  `days` windows it the way a daily or monthly cap would. */
  agentUsageSummary: (project: string, opts?: { thread?: number; days?: number }) =>
    req<LlmUsageSummary>('/api/agent/usage/summary'
                         + qs({ project, thread: opts?.thread, days: opts?.days })),
  /** One of this engagement's agent threads, as everyone on it sees
   *  it. Null when the project has not been asked anything yet —
   *  which is different from an empty thread somebody started. */
  /** Name a thread, for everyone on the engagement. An empty title
   *  clears it back to its number. */
  renameAgentSession: (project: string, thread: number, title: string) =>
    req<AgentSessionBrief>(
      `/api/agent/session/${thread}/rename` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ title }) }),
  agentSession: (project: string, thread?: number) =>
    req<AgentSession | null>('/api/agent/session' + qs({ project, thread })),
  /** Open a fresh thread. `closeCurrent` true replaces the
   *  conversation, closing the one that was open — closing, never
   *  deleting: what was asked during an engagement is part of it.
   *  False leaves it running and opens one alongside, which is what
   *  a new tab is. */
  newAgentSession: (project: string, closeCurrent = true) =>
    req<AgentSession>('/api/agent/session/new'
                      + qs({ project, close_current: closeCurrent }),
      { method: 'POST', body: '{}' }),
  /** Close one thread, for everyone on the engagement — it is the
   *  engagement's thread, not your tab. It stays readable by id. */
  /** The target's own agent session: one per target, created the
   *  first time it is asked for and the same one every time after, for
   *  everyone on the engagement. It is never closed — it is the
   *  running record of the operation against that host. */
  targetAgentSession: (project: string, target: string | number) =>
    req<AgentSession>('/api/agent/target-session'
                      + qs({ project, target: String(target) }),
      { method: 'POST', body: '{}' }),
  closeAgentSession: (project: string, thread: number) =>
    req<AgentSessionBrief>(`/api/agent/session/${thread}/close`
                           + qs({ project }),
      { method: 'POST', body: '{}' }),
  importReport: (project: string, content: string, format = 'auto',
                 mode: 'strict' | 'open' = 'strict',
                 decisions: Record<string, HostDecision> = {}) =>
    req<ImportResult>('/api/scans/import' + qs({ project }),
      { method: 'POST',
        body: JSON.stringify({ content, format, mode, decisions }) }),

  /** Upload a file for import without ever holding it in memory.
   *
   *  This exists because reading the file into a string does not work
   *  and does not say so. `Blob.text()` on anything 512 MiB or larger
   *  resolves with an EMPTY STRING in Chrome — no exception, no
   *  rejection — so a 2.5 GB Burp history arrived at the server as "",
   *  which it then reported as "could not tell what produced this".
   *  Measured: 400 MiB reads back whole, 512 MiB and up reads back as
   *  length 0.
   *
   *  XHR rather than fetch, only because fetch still cannot report
   *  upload progress and a multi-gigabyte post with no progress bar is
   *  indistinguishable from the hang this replaced.
   */
  uploadReport: (project: string, file: File, format = 'auto',
                 mode: 'strict' | 'open' = 'strict',
                 decisions: Record<string, HostDecision> = {},
                 onProgress?: (sent: number, total: number) => void) =>
    new Promise<ImportResult>((resolve, reject) => {
      const body = new FormData()
      body.append('file', file, file.name)
      const url = '/api/scans/import/upload' + qs({
        project, format, mode,
        decisions: Object.keys(decisions).length ? JSON.stringify(decisions) : '',
      })
      const xhr = new XMLHttpRequest()
      xhr.open('POST', url)
      xhr.withCredentials = true
      if (onProgress) {
        xhr.upload.onprogress = (e) =>
          onProgress(e.loaded, e.lengthComputable ? e.total : file.size)
      }
      xhr.onload = () => {
        let parsed: unknown = null
        try { parsed = JSON.parse(xhr.responseText) } catch { /* not JSON */ }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(parsed as ImportResult)
        } else {
          const detail = (parsed as { detail?: unknown } | null)?.detail
          reject(new Error(typeof detail === 'string' ? detail
                           : `import failed (HTTP ${xhr.status})`))
        }
      }
      xhr.onerror = () => reject(new Error('the upload did not reach the server'))
      xhr.onabort = () => reject(new Error('upload cancelled'))
      xhr.send(body)
    }),

  /** Finish an import whose file the server still holds.
   *
   *  The strict-mode survey keeps the uploaded file and hands back an
   *  `upload_id`. Answering the unknown-host question with this sends
   *  a few hundred bytes of decisions instead of the whole file again
   *  — which for a multi-gigabyte proxy history is the difference
   *  between a second upload and none.
   */
  resumeImport: (project: string, upload_id: string,
                 decisions: Record<string, HostDecision> = {},
                 mode: 'strict' | 'open' = 'strict',
                 background = false) =>
    req<ImportResult>('/api/scans/import/resume' + qs({ project }),
      { method: 'POST',
        body: JSON.stringify({ upload_id, decisions, mode, background }) }),

  importJobs: (project: string) =>
    req<ImportJob[]>('/api/scans/import/jobs' + qs({ project })),

  /** Release a held upload when the operator cancels. */
  discardHeld: (project: string, upload_id: string) =>
    req<void>(`/api/scans/import/held/${encodeURIComponent(upload_id)}`
              + qs({ project }), { method: 'DELETE' }),

  settings: () => req<SettingsBundle>('/api/settings'),
  /** The handful of site settings any signed-in user may see. */
  settingsDefaults: () => req<PublicDefaults>('/api/settings/defaults'),
  saveSettings: (values: Record<string, unknown>,
                 tokens: Record<string, string> = {}, confirmTrash = false) =>
    req<SettingsBundle>('/api/settings', {
      method: 'PATCH', body: JSON.stringify({
        values, test_tokens: tokens, confirm_trash: confirmTrash }),
    }),
  clearSetting: (key: string) =>
    req<void>(`/api/settings/${encodeURIComponent(key)}`, { method: 'DELETE' }),
  /** Tests the values in the form, not the ones already stored. */
  testProvider: (provider: string, values: Record<string, unknown>, to?: string) =>
    req<TestResult>(`/api/settings/test/${provider}`, {
      method: 'POST', body: JSON.stringify({ values, to: to || null }),
    }),

  users: () => req<User[]>('/api/users'),
  selectableUsers: () => req<SelectableUser[]>('/api/users/selectable'),
  createUser: (b: { username: string; password: string; email?: string; full_name?: string }) =>
    req<User>('/api/users', { method: 'POST', body: JSON.stringify(b) }),
  updateUser: (username: string, b: Record<string, unknown>) =>
    req<User>(`/api/users/${encodeURIComponent(username)}`, { method: 'PATCH', body: JSON.stringify(b) }),
  deleteUser: (username: string) =>
    req<void>(`/api/users/${encodeURIComponent(username)}`, { method: 'DELETE' }),
  groups: () => req<Group[]>('/api/groups'),
  createGroup: (name: string, description?: string) =>
    req<Group>('/api/groups', { method: 'POST', body: JSON.stringify({ name, description }) }),
  addGroupMember: (group: string, username: string) =>
    req<Group>(`/api/groups/${encodeURIComponent(group)}/members/${encodeURIComponent(username)}`, { method: 'POST' }),
  removeGroupMember: (group: string, username: string) =>
    req<void>(`/api/groups/${encodeURIComponent(group)}/members/${encodeURIComponent(username)}`, { method: 'DELETE' }),

  acl: (project: string) => req<Acl[]>(`/api/projects/${encodeURIComponent(project)}/acl`),
  grant: (project: string, b: { username?: string; group?: string; role: string }) =>
    req<Acl>(`/api/projects/${encodeURIComponent(project)}/acl`, { method: 'POST', body: JSON.stringify(b) }),
  revoke: (project: string, aclId: number) =>
    req<void>(`/api/projects/${encodeURIComponent(project)}/acl/${aclId}`, { method: 'DELETE' }),

  authMethods: () => req<{ password: boolean; google: boolean; magic_link: boolean; self_registration: boolean }>('/api/auth/methods'),
  requestMagicLink: (identifier: string) =>
    req<{ status: string; detail: string }>('/api/auth/magic-link',
      { method: 'POST', body: JSON.stringify({ identifier }) }),
  invite: (username: string) =>
    req<TestResult>(`/api/auth/invite/${encodeURIComponent(username)}`, { method: 'POST' }),

  googleStatus: () => req<{ enabled: boolean; reason: string | null }>('/api/auth/google/status'),
  updateProfile: (body: Record<string, unknown>) =>
    req<User>('/api/auth/me', { method: 'PATCH', body: JSON.stringify(body) }),
  apiKeys: () => req<Array<{ id: number; name: string; prefix: string; revoked: boolean; bypass_approvals: boolean; last_used_at: string | null; created_at: string }>>('/api/auth/keys'),
  createApiKey: (name: string) =>
    req<{ id: number; key: string; prefix: string }>('/api/auth/keys' + qs({ name }), { method: 'POST' }),
  setApiKeyBypass: (id: number, on: boolean) =>
    req<void>(`/api/auth/keys/${id}`, {
      method: 'PATCH', body: JSON.stringify({ bypass_approvals: on }) }),
  revokeApiKey: (id: number) => req<void>(`/api/auth/keys/${id}`, { method: 'DELETE' }),

  patchTarget: (project: string, host: string, body: Partial<Pick<Target,
    'hacked' | 'alive' | 'notes' | 'observed_waf' | 'reachability' | 'waf_notes'>>) =>
    req<Target>(`/api/targets/${encodeURIComponent(project)}/${encodeURIComponent(host)}`,
      { method: 'PATCH', body: JSON.stringify(body) }),

  // Ghost agents. Every call is project-scoped because an agent is:
  // enrolled into one project, tasked only from that project, and its
  // results import only there.
  agents: (project: string) => req<GhostAgent[]>('/api/ghosts' + qs({ project })),
  /** What the fleet has been logging, newest first. */
  ghostDebug: (project: string, p: {
    agent_id?: number; limit?: number; contains?: string
  } = {}) =>
    req<GhostDebugOut>('/api/ghosts/debug' + qs({ project, ...p })),
  enrollAgent: (project: string, body: {
    name: string; connection_mode?: string; target_os?: string; notes?: string
  }) =>
    req<AgentEnrolled>('/api/ghosts' + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),
  /** Rename, re-prioritise, set the regions it serves, or annotate it.
   *  Priority only matters in `primary` routing (lower goes first);
   *  regions only in `geo`. */
  patchAgent: (project: string, id: number, body: {
    name?: string; priority?: number; regions?: string; notes?: string
    /** Countries whose targets this ghost will accept. `[]` clears
     *  the restriction; omitting it leaves the list alone. */
    scan_countries?: string[]
    /** Collect this ghost's own log and send it back. Turning it off
     *  also discards what was already collected. */
    debug?: boolean
    /** Tasks this ghost may run at once. `0` clears the override and
     *  hands the decision back to the agent — `undefined` means "not
     *  supplied", so there has to be an explicit value for "undo". */
    parallel_override?: number
    /** Ports this ghost holds open for callbacks. DECLARATIVE: the
     *  list is the configuration, so saving `[80]` after `[80, 443]`
     *  stops 443. Omitting the field leaves that protocol alone. */
    listen_tcp?: number[]
    listen_udp?: number[]
    /** The decoy "Welcome to Oddjob" page. On by default; turn it off
     *  per ghost, or move it off 9443 where that port is in use.
     *  Omitting each leaves it unchanged. */
    welcome_enabled?: boolean
    welcome_port?: number
  }) =>
    req<GhostAgent>(`/api/ghosts/${id}` + qs({ project }),
      { method: 'PATCH', body: JSON.stringify(body) }),
  /** Rotate an agent's keys, keeping its record and history.
   *
   *  Its current identity stops being accepted immediately — a
   *  rotation that leaves the old key usable has rotated nothing — so
   *  the agent is dead until someone redeems the returned token on
   *  the host. The response says what to do there. */
  reenrollAgent: (project: string, id: number) => req<{
    agent: GhostAgent
    enroll_token: string
    enroll_expires_at: string
    server_public_key: string
    server_kex_public_key: string
    instructions: string
  }>(`/api/ghosts/${id}/reenroll` + qs({ project }), { method: 'POST' }),

  /** Stop it. Keeps the agent and everything it found; see the backend
   *  route for why this is not a delete. */
  killAgent: (project: string, id: number) =>
    req<GhostAgent>(`/api/ghosts/${id}/kill` + qs({ project }), { method: 'POST' }),
  /** Stop a ghost accepting new work, reversibly. It stays online and
   *  finishes what it holds. */
  pauseAgent: (project: string, id: number) =>
    req<GhostAgent>(`/api/ghosts/${id}/pause` + qs({ project }), { method: 'POST' }),
  /** Let a paused ghost take work again. */
  resumeAgent: (project: string, id: number) =>
    req<GhostAgent>(`/api/ghosts/${id}/resume` + qs({ project }), { method: 'POST' }),
  /** Hold a ghost's egress IP by hand so it will not rotate — the manual
   *  counterpart to the automatic holds a takeover and an open C2 listener
   *  place. Writes a persistent hold ("Held by operator"); the operator
   *  clears it with `clearIpHold`. Idempotent. */
  setIpHold: (project: string, id: number) =>
    req<GhostAgent>(`/api/ghosts/${id}/set-ip-hold` + qs({ project }),
      { method: 'POST' }),
  /** Release the hold on a ghost's egress IP so it may rotate again. A
   *  hold is set when a subdomain takeover is confirmed, or by hand;
   *  clearing it is the deliberate act that frees the address to move.
   *  Does NOT lift a live C2-listener hold, which is computed and releases
   *  itself when the listener closes. Idempotent. */
  clearIpHold: (project: string, id: number) =>
    req<GhostAgent>(`/api/ghosts/${id}/clear-ip-hold` + qs({ project }),
      { method: 'POST' }),
  /** One ghost's slice of the audit trail — its whole timeline, newest
   *  first. Both what the ghost did and what operators did to it. */
  ghostLog: (project: string, id: number, limit = 200) =>
    req<GhostLogEntry[]>(
      `/api/ghosts/${id}/log` + qs({ project, limit })),
  deleteAgent: (project: string, id: number) =>
    req<void>(`/api/ghosts/${id}` + qs({ project }), { method: 'DELETE' }),

  ghostDownloads: () => req<{
    builds: Array<{ os: string; arch: string; name: string
                    available: boolean; bytes: number }>
    any: boolean
  }>('/api/ghosts/downloads'),
  /** The binary itself is a normal authenticated GET; the cookie goes
   *  with it, so a plain link works and the browser streams it. */
  ghostDownloadUrl: (goos: string, arch: string) =>
    `/api/ghosts/download/${encodeURIComponent(goos)}/${encodeURIComponent(arch)}`,
  /** Which AWS account a provision for this project would use, and
   *  where its ghosts would dial. User on the project; no secrets. */
  cloudEffective: (project: string, provider?: CloudProvider) =>
    req<CloudEffective>('/api/ghosts/cloud/effective'
      + qs({ project, ...(provider ? { provider } : {}) })),
  /** The site-wide AWS account, or null. Site admin. */
  siteCloudAccount: (provider: CloudProvider) =>
    req<CloudAccount | null>('/api/site/cloud' + qs({ provider })),
  setSiteCloudAccount: (provider: CloudProvider, body: CloudAccountIn) =>
    req<CloudAccount>('/api/site/cloud' + qs({ provider }),
      { method: 'PUT', body: JSON.stringify(body) }),
  deleteSiteCloudAccount: (provider: CloudProvider) =>
    req<void>('/api/site/cloud' + qs({ provider }), { method: 'DELETE' }),
  testSiteCloudAccess: (provider: CloudProvider, body: CloudTestIn) =>
    req<CloudAccessTest>('/api/site/cloud/test' + qs({ provider }),
      { method: 'POST', body: JSON.stringify(body) }),
  /** The engagement's OWN AWS account (an override of the site's), or
   *  null. Admin on the project. */
  cloudAccount: (project: string, provider: CloudProvider) =>
    req<CloudAccount | null>('/api/ghosts/cloud' + qs({ project, provider })),
  setCloudAccount: (project: string, provider: CloudProvider, body: CloudAccountIn) =>
    req<CloudAccount>('/api/ghosts/cloud' + qs({ project, provider }),
      { method: 'PUT', body: JSON.stringify(body) }),
  /** Removes the override; the project falls back to the site account.
   *  Instances already launched keep running. */
  deleteCloudAccount: (project: string, provider: CloudProvider) =>
    req<void>('/api/ghosts/cloud' + qs({ project, provider }), { method: 'DELETE' }),
  /** sts:GetCallerIdentity with the stored key, or with unsaved values
   *  from the form. Admin. 200 either way; `ok` says whether AWS took it. */
  testCloudAccess: (project: string, provider: CloudProvider, body: CloudTestIn) =>
    req<CloudAccessTest>('/api/ghosts/cloud/test' + qs({ project, provider }),
      { method: 'POST', body: JSON.stringify(body) }),
  /** Elastic IP quota headroom in the EFFECTIVE account's region, read
   *  from AWS with its stored key. Admin. */
  cloudEipHeadroom: (project: string, region?: string) =>
    req<CloudEipHeadroom>('/api/ghosts/cloud/eip-headroom'
      + qs({ project, ...(region ? { region } : {}) })),
  /** Every region the effective account can launch in, each with its
   *  Elastic IP headroom. Admin. Cached server-side for a minute. */
  cloudRegions: (project: string, provider?: CloudProvider) =>
    req<CloudRegions>('/api/ghosts/cloud/regions'
      + qs({ project, ...(provider ? { provider } : {}) })),
  /** Recommended instance sizes that every one of `regions` can launch
   *  (empty = all enabled regions), with a fit note from the live fleet.
   *  Admin. */
  cloudInstanceTypes: (project: string, regions: string[], provider?: CloudProvider) =>
    req<CloudInstanceTypes>('/api/ghosts/cloud/instance-types'
      + qs({ project, ...(provider ? { provider } : {}),
             ...(regions.length ? { regions: regions.join(',') } : {}) })),
  /** The autoscaling policy in force: a project's, or with no project the
   *  site default. */
  autoscalePolicy: (project?: string) =>
    req<AutoscalePolicy>(autoscalePolicyUrl(project)),
  /** Admin. 422 with the reason when a split is not 100%. */
  setAutoscalePolicy: (project: string | undefined, body: AutoscalePolicyIn) =>
    req<AutoscalePolicy>(autoscalePolicyUrl(project),
      { method: 'PUT', body: JSON.stringify(body) }),
  /** Skip the rest of a cloud's wait after a failed launch, for one try. */
  tryCloudNow: (project: string, provider: CloudProvider) =>
    req<AutoscalePolicy>('/api/ghosts/cloud/autoscale-try' + qs({ project, provider }),
      { method: 'POST' }),
  /** A project: follow the site default. The site: remove the default. */
  dropAutoscalePolicy: (project?: string) =>
    req<AutoscalePolicy>(autoscalePolicyUrl(project), { method: 'DELETE' }),
  /** Launch `count` ghosts on the effective account and enrol them, in
   *  `region` (default: the account's). Admin. 409 when no account is
   *  configured anywhere, or the region has fewer free Elastic IPs. */
  provisionCloud: (project: string, count: number, region?: string,
                   provider?: CloudProvider) =>
    req<CloudProvisionResult>('/api/ghosts/cloud/provision'
      + qs({ project, ...(provider ? { provider } : {}) }),
      { method: 'POST', body: JSON.stringify({ count, ...(region ? { region } : {}) }) }),
  /** Bind a fresh public IP to a provisioned ghost. User role. */
  cycleCloudIp: (agentId: number) =>
    req<{ ok: boolean; ip: string }>(`/api/ghosts/cloud/${agentId}/cycle`,
      { method: 'POST' }),
  /** Terminate the instance and release its address. Admin. */
  terminateCloud: (agentId: number) =>
    req<{ ok: boolean }>(`/api/ghosts/cloud/${agentId}/terminate`,
      { method: 'POST' }),
  reachAgent: (project: string, id: number) =>
    req<{ ok: boolean; detail: string; status: Record<string, unknown> | null }>(
      `/api/ghosts/${id}/reach` + qs({ project }), { method: 'POST' }),

  /** Record what somebody concluded about one finding. */
  setTriage: (vulnId: number, triage: string, note?: string) =>
    req<{ changed: number; noted?: number; refused: number[] }>(
      `/api/vulns/${vulnId}/triage`,
      { method: 'PATCH',
        // The same verdict with a note records the note alone
        // (`noted`), which is how a reason is added after the fact.
        body: JSON.stringify(note ? { triage, note } : { triage }) }),

  /** The same verdict across a selection.
   *
   *  Triage is the bulk job — a scanner produces thousands of
   *  findings and most of a review is marking families of them at
   *  once. `refused` names anything the caller could not write to,
   *  rather than silently skipping it. */
  setTriageBulk: (ids: number[], triage: string) =>
    req<{ changed: number; refused: number[] }>(
      '/api/vulns/triage',
      { method: 'POST', body: JSON.stringify({ ids, triage }) }),

  /** Remove a finding from the database. The server checks the
   *  caller's role against the target and cascades to secrets;
   *  proofs are kept (SET NULL) as evidence it was real. */
  deleteVuln: (vulnId: number) =>
    req<Deleted>(`/api/vulns/${vulnId}`, { method: 'DELETE' }),

  // ---- trash (backend/app/routers/trash.py) ----
  trashPage: (project: string, o: { q?: string; kind?: string; sort?: string
                                    order?: 'asc' | 'desc'; limit?: number; offset?: number }) =>
    req<TrashPage>(`/api/projects/${encodeURIComponent(project)}/trash` + qs(o)),
  trashRestore: (project: string, ids: number[], merge = false) =>
    req<TrashRestore>(`/api/projects/${encodeURIComponent(project)}/trash/restore`,
      { method: 'POST', body: JSON.stringify({ ids, merge }) }),
  /** For good. Without `ids`, everything in it, and `confirm` is the project's code. */
  trashPurge: (project: string, ids: number[] | null, confirm = '') =>
    req<{ deleted: number }>(`/api/projects/${encodeURIComponent(project)}/trash/purge`,
      { method: 'POST', body: JSON.stringify({ ids, confirm }) }),
  trashRetention: (project: string) =>
    req<TrashRetention>(`/api/projects/${encodeURIComponent(project)}/trash/retention`),
  setTrashRetention: (project: string, days: number | null, confirm = false) =>
    req<TrashRetention>(`/api/projects/${encodeURIComponent(project)}/trash/retention`,
      { method: 'PUT', body: JSON.stringify({ days, confirm }) }),
  /** What a value would remove. `days` null is the site's; no project, the site itself. */
  trashImpact: (project: string | null, days: number | null) =>
    req<TrashImpact>((project
      ? `/api/projects/${encodeURIComponent(project)}/trash/retention/preview`
      : '/api/settings/trash/preview') + qs({ days })),

  /** Change the severity of one finding. A person's judgement about
   *  how bad it is, independent of what the scanner reported. */
  setSeverity: (vulnId: number, severity: string) =>
    // `severity` and `severity_source` are where the finding stands
    // afterwards (#552), which the optimistic control reconciles to.
    req<{ changed: number; refused: number[]; severity?: string | null;
          severity_source?: string | null }>(
      `/api/vulns/${vulnId}/severity`,
      { method: 'PATCH', body: JSON.stringify({ severity }) }),

  cvssScore: (vector: string) =>
    req<{ vector: string; score: number }>('/api/vulns/cvss/score' + qs({ vector })),
  /** A person's save: the vector stops being a suggestion. */
  saveCvss: (vulnId: number, vector: string) =>
    req<VulnDetail>(`/api/vulns/${vulnId}`,
      { method: 'PATCH', body: JSON.stringify({ cvss_vector: vector }) }),

  /** The credential behind a secret finding.
   *
   *  Its own call, not a field on the vuln: a value returned by the
   *  detail endpoint is a value in every list and export that
   *  endpoint feeds. Needs the `user` role and is written to the
   *  audit log before it answers. */
  revealSecret: (vulnId: number) =>
    req<{ secret: string; detector: string | null }>(
      `/api/vulns/${vulnId}/secret`),

  /** Ask a Ghost to check whether this finding's credential is live.
   *  `confirm` is the operator's statement that the client permits it,
   *  needed only when the engagement's ROE does not; it is recorded in
   *  the audit log with the caller's name. Returns no value, ever. */
  validateSecret: (vulnId: number, confirm = false) =>
    req<{ vuln_id: number; task_id: number; status: string; basis: string;
          already_queued: boolean }>(
      `/api/vulns/${vulnId}/secret/validate`,
      { method: 'POST', body: JSON.stringify({ confirm }) }),

  /** Store or replace the credential on a finding by hand. */
  storeSecret: (vulnId: number, body: {
    secret: string
    detector?: string | null
    asset_url?: string | null
    path?: string | null
    line?: number | null
  }) => req<{ secret: string; detector: string | null }>(
    `/api/vulns/${vulnId}/secret`, { method: 'POST', body: JSON.stringify(body) }),

  /** Every stored credential, in clear, with where it came from.
   *
   *  Bulk and unmasked, which `revealSecret` deliberately is not.
   *  The job it serves is triaging several hundred of these at
   *  once; the guards that survive at that size are the `user`
   *  role per project and one audit entry per read.
   *
   *  `filters` narrows the set server-side (triage, severity,
   *  detector, host, …) so "hide the false positives" works on
   *  this list the same way it does on the findings table. */
  secrets: (project?: string, o: { filters?: string; logic?: 'and' | 'or'
                                   limit?: number; offset?: number } = {}) =>
    req<SecretRow[]>('/api/secrets' + qs({ project, ...o })),

  /** The source around a credential. Same guards as `revealSecret`:
   *  it returns a file that CONTAINS the value, so it discloses
   *  everything that endpoint does and the surrounding code too. */
  secretSource: (vulnId: number, view?: string) =>
    req<SecretSource>(
      `/api/vulns/${vulnId}/secret/source` + qs({ view })),

  ghostRouting: (project: string) =>
    req<GhostRouting>('/api/ghosts/routing' + qs({ project })),
  /** Either field alone: changing the parallelism must not require
   *  restating the routing mode. */
  setGhostRouting: (project: string,
                   body: { mode?: string; max_parallel?: number
                           scan_countries?: string[]
                           /** Merged: {kind: n} sets one, {kind: 0}
                            *  removes it, others are left alone. */
                           kind_limits?: Record<string, number> }) =>
    req<GhostRouting>('/api/ghosts/routing' + qs({ project }),
      { method: 'PUT', body: JSON.stringify(body) }),
  /** One task per subject, created server-side in one request.
   *
   *  The client used to POST once per subject, which is 1,738 requests
   *  for a reverse-lookup sweep. Scope is checked per subject and the
   *  refusals come back named: one target being out of scope is not a
   *  reason to refuse the rest. */
  /** `skipped` maps a subject to the task that already answered it with
   *  nothing. Set `rescanUnresponsive` to ask those again anyway. */
  queueTasksBulk: (project: string, kind: string, subjects: string[],
                   args: Record<string, unknown> = {},
                   agentId: number | null = null, region?: string,
                   rescanUnresponsive = false, rescan = false,
                   priority?: TaskPriority) =>
    req<{ ids: number[]; refused: Record<string, string>; queued: number
          skipped: Record<string, number>; already_queued?: string[]
          already_done?: string[] }>(
      '/api/ghosts/tasks/bulk' + qs({ project }),
      { method: 'POST',
        body: JSON.stringify({ kind, subjects, args, agent_id: agentId,
                               region: region || undefined,
                               rescan_unresponsive: rescanUnresponsive,
                               rescan, priority }) }),

  /** Queue for the project rather than a named agent, so the routing
   *  mode decides which Ghost runs it. */
  queuePooledTask: (project: string, kind: string,
                    args: Record<string, unknown>, region?: string,
                    priority?: TaskPriority) =>
    req<GhostTask>('/api/ghosts/tasks' + qs({ project }),
      { method: 'POST', body: JSON.stringify({ kind, args, region, priority }) }),

  agentTasks: (project: string, id: number, limit = 50) =>
    req<GhostTask[]>(`/api/ghosts/${id}/tasks` + qs({ project, limit })),
  queueTask: (project: string, id: number, kind: string, args: Record<string, unknown>,
              priority?: TaskPriority) =>
    req<GhostTask>(`/api/ghosts/${id}/tasks` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ kind, args, priority }) }),
  // The step that makes a scan count: a result arrives with no operator
  // attached, so anything the project has not seen is surveyed and
  // nothing is written until someone answers.
  importTaskResult: (project: string, agentId: number, taskId: number,
                     decisions: Record<string, HostDecision>) =>
    req<ImportResult>(`/api/ghosts/${agentId}/tasks/${taskId}/import` + qs({ project }),
      { method: 'POST', body: JSON.stringify({ decisions }) }),

  // --- slack handles ---
  /**
   * One person's Slack handle for one engagement.
   *
   * Three routes, one resource, one state: GET says whether to ask and
   * with what, POST records an answer and attempts the channel invites,
   * POST `/decline` stops the asking for this engagement. All three
   * return the same shape, so they are one call here — which also keeps
   * the response type written once rather than three times.
   *
   * `answer` omitted is the GET. It never writes, so it is safe to run
   * on opening a project.
   */
  slackMe: (project: string,
            answer?: { handle: string; save_as_default: boolean }
                     | 'decline' | 'adopt') =>
    req<{
      slack_enabled: boolean
      /** Ask now: Slack is on for this project and this person has
       *  neither confirmed a handle nor declined FOR THIS WORKSPACE.
       *  Scoped to the workspace rather than the engagement — a handle
       *  given once should not be asked for again because a second
       *  engagement started in the same Slack. */
      prompt: boolean
      /** A handle is on record for this workspace, but they are not in
       *  this engagement's channel yet. Offer to add them instead of
       *  asking a question they have answered. */
      can_adopt: boolean
      /** Their profile default, for the one-click answer. */
      default_handle: string | null
      /** What they already gave for THIS project, which may differ from
       *  the default — a consultant can be in the client's workspace
       *  under another name. */
      handle: string | null
      confirmed: boolean
      declined: boolean
      channels: string[]
      /** Verbatim from the server: `channel: added` or `channel: <reason>`
       *  per destination, joined with "; ". An invite can fail — commonly
       *  because the person is not in the Slack workspace yet — and this
       *  is the only place that says so. */
      invite_result: string | null
    }>(`/api/projects/${encodeURIComponent(project)}/slack/me`
         + (answer === 'decline' ? '/decline'
            : answer === 'adopt' ? '/adopt' : ''),
      answer === undefined ? undefined : {
        method: 'POST',
        // The decline route takes no body; an empty object keeps the
        // Content-Type honest rather than sending `null`.
        body: JSON.stringify(
          answer === 'decline' || answer === 'adopt' ? {} : answer),
      }),
  // --- user invites ---
  /**
   * Create an account from an email address and invite its owner to it,
   * granting the projects named in one step.
   *
   * `password` is only for a deployment with no SMTP, where no invitation
   * can be sent. With mail configured, leave it out: the account is created
   * with no password at all until its owner sets one through the link.
   *
   * Collisions are 409s, never merges — the server will not attach an
   * invitation to an account that already exists. `invited: false` with a
   * 201 means the account and grants were created but the email did not go
   * out; `detail` says why and the per-row Invite button retries.
   */
  inviteUser: (b: {
    email: string
    full_name?: string
    /** Omit to let the server derive it from the address. */
    username?: string
    password?: string
    grants: Array<{ project: string; role: string }>
  }) => req<{ user: User; invited: boolean; detail: string; grants: Acl[] }>(
    '/api/users/invite', { method: 'POST', body: JSON.stringify(b) }),
  // --- end user invites ---
  // --- targets enumerate ---
  // Shapes are written inline rather than as exported interfaces so the
  // whole addition stays in one fenced block; other sessions are editing
  // this file and a type declaration three hundred lines up is the part
  // that does not merge. Consumers derive them with
  // `Awaited<ReturnType<typeof api.enumeratePending>>[number]`.

  /** Finished Ghost lookups whose answer the inventory does not carry yet.
   *
   *  The raw task output is not on TaskOut and should not be — the agent
   *  list would then haul every scan's output — so the server reads it
   *  and returns only the choice. Derived, never stored: applying one
   *  makes it stop being returned. */
  enumeratePending: (project: string) =>
    req<Array<{
      task_id: number
      /** reverse_ip (address → names) or nslookup (name → addresses). */
      kind: string
      subject: string
      target_host: string
      field: 'host' | 'ip_address'
      options: string[]
      /** A source did not answer, so `options` is a floor, not a total. */
      partial: boolean
      note: string | null
      finished_at: string | null
      /** What the server will do with this, if anything.
       *
       *  auto     deterministic — `POST /api/enumerate/auto` applies it
       *  choice   genuinely ambiguous; a person picks
       *  blocked  nothing to pick. Scope refused it, somebody already
       *           refused it, or the lookup came back empty. Reported,
       *           never applied, and NOT a question — the fix is a
       *           scope edit, not a dropdown. */
      decision: 'auto' | 'choice' | 'blocked'
      /** One sentence saying what will happen, or why nothing will. */
      plan: string
      /** The subset of `options` that would actually be written. */
      applicable: string[]
      /** Each entry that will not be, and why. Named, never counted. */
      refused: Record<string, string>
    }>>('/api/enumerate/pending' + qs({ project })),

  /** Apply every lookup result whose answer is not in doubt.
   *
   *  Idempotent and safe on every refresh: the work list is derived
   *  from what the inventory is still missing, so a second call with
   *  nothing to do writes nothing. What counts as "not in doubt" is
   *  decided server-side — adding an address to a host we already hold
   *  never is, and anything that turns on an address being SHARED
   *  stays with a person. */
  enumerateAuto: (project: string) =>
    req<{
      /** host → the addresses it gained. */
      addresses_added: Record<string, string[]>
      /** Address-named rows that learned their name. */
      renamed: Record<string, string>
      /** Address-named rows folded into a target already held. */
      merged: Record<string, string>
      /** New targets created from the other names on a shared address. */
      created: string[]
      refused: Record<string, string>
      /** Still a person's decision, with the question. */
      deferred: Record<string, string>
    }>('/api/enumerate/auto' + qs({ project }), { method: 'POST', body: '{}' }),

  /** Write a chosen lookup answer onto the target.
   *
   *  An ADDRESS-named row taking a name the project already holds is
   *  merged into it — the operator ruled that automatic, and it is low
   *  risk because such a row is nearly always sparse. Two established
   *  FQDNs still refuse with a 409 and point at /api/enumerate/merge,
   *  where the plan is shown first. */
  enumerateResolve: (project: string, body: {
    host: string; field: 'host' | 'ip_address'; value: string
    /** Every name the lookup returned, not only the chosen one. The
     *  server records the rest against the target: an address
     *  answering to several names is usually shared hosting or a load
     *  balancer, and those others are leads worth keeping. */
    also_resolved?: string[]
    /** Of those others, the ones to create as targets in their own
     *  right. Scope decides, as everywhere else. */
    add?: string[]
    /** And the ones to refuse. Remembered rather than skipped, so
     *  domain detection does not propose them again next week. */
    deny?: string[]
  }) =>
    req<{
      host: string; ip_address: string | null
      ip_addresses: string[]
      /** Named rather than counted: "3 added" with no list is not
       *  something anybody can check, and `out_of_scope` is the half
       *  that most needs reading. */
      added: string[]
      denied: string[]
      out_of_scope: Record<string, string>
    }>('/api/enumerate/resolve' + qs({ project }),
      { method: 'POST', body: JSON.stringify(body) }),

  /** The project's included CIDR scope, with how many targets sit in
   *  each. `targets: 0` means nothing there has been looked at — which
   *  is not the same claim as the range being empty. */
  enumerateRanges: (project: string) =>
    req<Array<{ value: string; kind: string; addresses: number; targets: number }>>(
      '/api/enumerate/ranges' + qs({ project })),

  /** How many addresses have never been located, and whether we can
   *  locate them at all. Writes nothing. */
  enumerateGeolocation: (project: string) =>
    req<GeoReport>('/api/enumerate/geolocation' + qs({ project })),
  /** Locate every address that has not been looked up yet.
   *
   *  The one Enumerate action that sends no packets and needs no
   *  agent: it reads MaxMind's GeoLite2 files on the Oddjob host's
   *  own disk, and nothing about the estate leaves the installation.
   *
   *  Bounded per call — a non-zero `remaining` in the reply means
   *  press it again, not that it failed. */
  enumerateGeolocate: (project: string) =>
    req<GeoReport>('/api/enumerate/geolocate' + qs({ project }),
                   { method: 'POST', body: '{}' }),
  /** What this engagement will actually do with Slack, resolved.
   *  Three of these are not stored on the project — a project with no
   *  channel still has one, derived from its codename and the site
   *  prefix, and whether anything is sent at all depends on tokens
   *  rather than on the channel. A page showing only the stored
   *  fields would be misleading. */
  projectSlack: (project: string) => req<{
    /** A token resolves AND its channel exists. Both, because a token
     *  on its own posts into a channel_not_found. */
    active: boolean
    disabled: boolean
    token_resolves: boolean
    channel_state: 'present' | 'missing' | 'unknown' | 'no_token'
    channel_checked_at: string | null
    channel: string
    channel_is_explicit: boolean
    delivery: 'site' | 'override' | 'both'
    site_token_set: boolean
    project_token_set: boolean
    private: boolean
    /** Why it is off, when it is. Empty when it is on. */
    inactive_reason: string
  }>(`/api/projects/${encodeURIComponent(project)}/slack`),

  /** Ask Slack which engagement channels actually exist. One listing
   *  call per distinct bot token, so this covers every project at
   *  roughly the cost of covering one. Omit `project` for all of them. */
  refreshSlackChannels: (project?: string) => req<{
    checked: number
    states: Record<string, number>
    projects: Record<string, 'present' | 'missing' | 'unknown' | 'no_token'>
  }>('/api/projects/slack/refresh' + qs({ project }), { method: 'POST' }),
  setProjectSlack: (project: string, body: {
    channel?: string; delivery?: string; token?: string
    disabled?: boolean
    private?: boolean; create?: boolean
  }) => req<Awaited<ReturnType<typeof api.projectSlack>>>(
    `/api/projects/${encodeURIComponent(project)}/slack`,
    { method: 'PUT', body: JSON.stringify(body) }),

  decepticon: (project: string) => req<DecepticonState>(
    `/api/projects/${encodeURIComponent(project)}/decepticon`),
  setDecepticon: (project: string, enabled: boolean, rotate = false) =>
    req<DecepticonState>(`/api/projects/${encodeURIComponent(project)}/decepticon`,
      { method: 'PUT', body: JSON.stringify({ enabled, rotate }) }),
  decepticonFiles: async (project: string) => {
    const all: DecepticonFile[] = []
    for (let page = 5000; page === 5000; ) {
      const rows = await req<DecepticonFile[]>(
        `/api/projects/${encodeURIComponent(project)}/decepticon/files`
        + qs({ offset: all.length }))
      all.push(...rows)
      page = rows.length
    }
    return all
  },

  /** What merging one target into another would do. Writes nothing —
   *  fetched and shown before the operator is asked to confirm. */
  mergePlan: (project: string, host: string, into: string) => req<{
    source: string; destination: string
    services_moved: number; vulns_moved: number; pocs_moved: number
    web_moved: number; implants_moved: number; events_moved: number
    /** Ports on both sides. The records are combined, not dropped. */
    service_conflicts: string[]
    implant_conflicts: string[]
    /** Byte-identical captures already held. The only thing a merge
     *  actually removes. */
    web_duplicates: number
    fields_filled: string[]
    fields_differing: string[]
    warnings: string[]
  }>('/api/enumerate/merge-plan' + qs({ project, host, into })),

  /** Fold one target into another. The destination survives.
   *
   *  `keepName` is which of the two names the survivor carries, and
   *  must be one of them — the server refuses a third. Omitted means
   *  the destination's, which is what this call did before the choice
   *  existed. The name not carried is kept as an alternate name, so
   *  choosing moves a name rather than losing one. */
  /** Make this target a member of another engagement too — one live
   *  row, not a copy. Admin on both. Across clients the server wants
   *  `confirm` = "THIS,OTHER" and answers 428 until it gets it. */
  /** Every web server on a target, one per scheme://host:port/. */
  dnsRecords: (project: string, host: string) =>
    req<DnsRecord[]>(`/api/targets/${encodeURIComponent(project)}/`
                     + `${encodeURIComponent(host)}/dns`),
  webOrigins: (project: string, host: string) =>
    req<WebOrigin[]>(`/api/targets/${encodeURIComponent(project)}/`
                     + `${encodeURIComponent(host)}/web-origins`),
  /** The sixteen target colors and this engagement's legend for them. */
  targetColors: (project: string) =>
    req<TargetColors>(`/api/projects/${encodeURIComponent(project)}/target-colors`),
  /** Replace the legend. An empty label removes that color's entry. */
  setTargetColorLegend: (project: string, legend: Record<string, string>) =>
    req<TargetColors>(`/api/projects/${encodeURIComponent(project)}/target-colors`,
      { method: 'PUT', body: JSON.stringify({ legend }) }),
  /** Color (or, with null, clear) these targets. Only this project's. */
  applyTargetColor: (project: string, ids: number[], color: string | null) =>
    req<{ updated: number; color: string | null }>(
      `/api/projects/${encodeURIComponent(project)}/target-colors/apply`,
      { method: 'POST', body: JSON.stringify({ ids, color }) }),
  shareTarget: (project: string, host: string, other: string, confirm = '') =>
    req<Target>(`/api/targets/${encodeURIComponent(project)}/`
                + `${encodeURIComponent(host)}/share`,
      { method: 'POST', body: JSON.stringify({ project: other, confirm }) }),
  /** Take a shared target out of THIS engagement; the others keep it,
   *  with everything recorded against it. */
  unshareTarget: (project: string, host: string) =>
    req<{ ok: boolean; host: string; removed_from: string
          remains_in: string[]; outcome: string }>(
      `/api/targets/${encodeURIComponent(project)}/`
      + `${encodeURIComponent(host)}/unshare`,
      { method: 'POST', body: '{}' }),
  mergeTargets: (project: string, host: string, into: string,
                 keepName?: string) =>
    req<{ ok: boolean; surviving: string; removed: string; summary: string }>(
      '/api/enumerate/merge' + qs({ project, host }),
      { method: 'POST',
        body: JSON.stringify({ into, confirm: true, keep_name: keepName }) }),

  /** What deleting a project would destroy. Counted, not estimated. */
  deletionPreview: (project: string) => req<{
    code: string; targets: number; services: number; vulns: number
    pocs: number; credentials: number; agents: number; trash: number
    /** Non-empty when agents would go with it — the one consequence
     *  that reaches outside this database. */
    agent_warning: string
    /** Shared targets are not destroyed — they stay, with their
     *  findings, in the other engagement(s). Counted separately so
     *  the "destroys" list does not overstate the loss. */
    shared_kept?: number
    shared_warning?: string
  }>(`/api/projects/${encodeURIComponent(project)}/deletion`),

  /** Delete a project and everything in it. The code must be passed
   *  back; the server refuses otherwise, so this cannot be done by a
   *  stray scripted DELETE either. */
  deleteProject: (project: string) =>
    req<void>(`/api/projects/${encodeURIComponent(project)}`
              + qs({ confirm: project }), { method: 'DELETE' }),

  // --- project scope ---
  // The shapes are written inline rather than as exported interfaces so
  // this block stays one contiguous addition; ProjectConfigView derives
  // its types from these signatures, so there is still only one
  // definition. Note `kind` includes 'wildcard' and 'country', which the
  // older ScopeEntry above predates.
  projectConfig: (project: string) =>
    req<{
      project: Project
      scope: Array<{
        id: number
        kind: 'cidr' | 'ipv4' | 'ipv6' | 'fqdn' | 'wildcard' | 'country'
        value: string
        included: boolean
        /** An FQDN entry whose zone comes with it: `acme.example` set
         *  this way also covers `a.acme.example`. Only ever true on an
         *  `fqdn`. */
        include_subdomains: boolean
        /** Operator-declared, never looked up. Null is "undetermined",
         *  which is a different claim from "no country". */
        country: string | null
        notes: string | null
      }>
      /** Whether anything in the lists could refuse anything. */
      scope_defined: boolean
      /** Once true the project may not acquire anything outside the list. */
      allowlist_active: boolean
    }>(`/api/projects/${encodeURIComponent(project)}/config`),

  updateProject: (project: string, body: {
    name?: string; client?: string | null; codename?: string | null
    description?: string | null; status?: string
    /** Closing a project removes what is in its trash. */
    confirm_trash?: boolean
    /** Standing orders. Admin only — the server answers 403 to anyone
     *  else, which is why the UI does not offer them to a plain user. */
    auto_amass?: boolean; auto_resolve_ips?: boolean
    auto_reverse_dns?: boolean; auto_nmap?: string; nmap_aggressive?: boolean
    auto_web?: string;
    auto_nuclei?: string
    auto_poc?: string
    auto_vhost?: boolean; auto_httpx?: boolean; kitchen_sink?: boolean
    auto_params?: boolean; auto_graphql?: boolean; auto_shares?: boolean
    auto_xss?: boolean; auto_jwt?: string
    url_wordlist?: string | null; user_agent?: string | null
    user_agent_random?: boolean
    /** Bash run as root on each AWS Ghost's EC2 host at provision.
     *  Admin only — the server answers 403 to anyone else, because it
     *  is root-level RCE on every instance the project launches.
     *  `null` CLEARS it; omit to leave alone; empty is a no-op. */
    ghost_post_install?: string | null
    /** The rules of engagement. ISO-8601 UTC for the dates.
     *
     *  `null` here means LEAVE ALONE, not clear — the server skips
     *  it deliberately, so a form that posts every field cannot
     *  remove an engagement's expiry on the way past while saving
     *  something else. Use `clearEngagementWindow`. */
    engagement_starts_at?: string | null
    engagement_ends_at?: string | null
    /** read_only | state_changing | destructive. */
    max_impact?: string
    /** See Project.validate_secrets. */
    validate_secrets?: boolean
    /** See Project.auto_version_confirm. */
    auto_version_confirm?: boolean
    auto_triage?: boolean
    llm_connection_id?: number | null
    agent_max_jobs?: number | null
    agent_token_limit?: number | null
    agent_cost_limit?: number | null
  }) =>
    req<Project>(`/api/projects/${encodeURIComponent(project)}`,
      { method: 'PATCH', body: JSON.stringify(body) }),

  /** What the standing orders that are ON have still not done.
   *
   *  An empty list means nothing is outstanding that the project is
   *  permitted to touch. It does NOT mean the estate is fully
   *  enumerated — a policy that is off has no gap by definition, and a
   *  host the scope gate refuses is not a gap because no cycle will
   *  ever queue it. Which is why each entry names its policy. */
  standingOrderGaps: (project: string) =>
    req<{ policy: string; what: string; outstanding: number }[]>(
      `/api/projects/${encodeURIComponent(project)}/standing-orders/gaps`),

  /** Remove both engagement dates, leaving testing unbounded by date.
   *
   *  Its own call because a PATCH cannot do it: taking the bound off
   *  an authorisation has to be something somebody meant, and the
   *  server audits who did. */
  clearEngagementWindow: (project: string) =>
    req<void>(
      `/api/projects/${encodeURIComponent(project)}/engagement-window`,
      { method: 'DELETE' }),

  /** Append entries. `included` picks the list; a line's own leading `!`
   *  still wins, because that is how scope documents are pasted.
   *
   *  `include_subdomains` applies to the FQDN lines in the batch and is
   *  dropped on the rest. On an entry the project ALREADY has in scope
   *  the server refuses it and says so in `scope_errors` rather than
   *  widening a live allowlist from a re-paste — use `patchProjectScope`
   *  on that one entry. */
  addProjectScope: (project: string, body: {
    lines?: string[]; countries?: string[]; included?: boolean
    country?: string | null; include_subdomains?: boolean
  }) =>
    req<ProjectCreated>(`/api/projects/${encodeURIComponent(project)}/scope`,
      { method: 'POST', body: JSON.stringify(body) }),

  patchProjectScope: (project: string, entryId: number, body: {
    included?: boolean; country?: string | null; notes?: string | null
    include_subdomains?: boolean
  }) =>
    req<{ id: number; kind: string; value: string; included: boolean
          include_subdomains: boolean
          country: string | null; notes: string | null }>(
      `/api/projects/${encodeURIComponent(project)}/scope/${entryId}`,
      { method: 'PATCH', body: JSON.stringify(body) }),

  deleteProjectScope: (project: string, entryId: number) =>
    req<void>(`/api/projects/${encodeURIComponent(project)}/scope/${entryId}`,
      { method: 'DELETE' }),

  /** Which hosts the project already holds that the lists would refuse.
   *  Read-only: nothing is deleted until `applyProjectScope`. */
  /** Where these lists contradict themselves: a host in scope by
   *  name whose address is out of scope. The gate refuses it, so
   *  each one is a host the engagement believes it is testing and
   *  is not. */
  scopeConflicts: (project: string) =>
    req<ScopeConflicts>(
      `/api/projects/${encodeURIComponent(project)}/scope/conflicts`),
  /** Delete the entries that resolve them. The rows are NAMED and
   *  checked against what the strategy would choose now, so a stale
   *  page cannot delete an entry that stopped being a conflict. */
  resolveScopeConflicts: (project: string, strategy: string,
                          entryIds: number[]) =>
    req<ScopeConflicts>(
      `/api/projects/${encodeURIComponent(project)}/scope/conflicts/resolve`,
      { method: 'POST',
        body: JSON.stringify({ strategy, entry_ids: entryIds }) }),
  scopeViolations: (project: string) =>
    req<ScopeApplyResult>(
      `/api/projects/${encodeURIComponent(project)}/scope/violations`),

  /** `remove` needs the hosts named. Applying to "whatever the report
   *  said" acts on a list that may have moved since it was read, and the
   *  server refuses it for the same reason. */
  applyProjectScope: (project: string, action: 'report' | 'remove' | 'ignore',
                      hosts: string[] = []) =>
    req<ScopeApplyResult>(
      `/api/projects/${encodeURIComponent(project)}/scope/apply`,
      { method: 'POST', body: JSON.stringify({ action, hosts }) }),

  // site health and the audit trail — site admin only
  siteHealth: () => req<SiteHealth>('/api/health/site'),
  /** Download the configured GeoLite2 editions from MaxMind.
   *
   *  The one outbound request geolocation ever makes, and it carries
   *  no addresses — it is a file download. Every lookup afterwards is
   *  against that file on this host. Site admin only. */
  refreshGeoip: () => req<{
    ok: boolean
    /** edition -> "ok", or what went wrong with that one. Three
     *  downloads are three outcomes and one boolean cannot say which
     *  of them failed. */
    editions: Record<string, string>
    databases: Record<string, { size: number; built: string }>
  }>('/api/settings/geoip/refresh', { method: 'POST', body: '{}' }),
  auditLog: (f: AuditFilter = {}) => req<AuditPage>('/audit/json' + qs({ ...f })),
  /** The export is a download, not a fetch: it carries the filters so the
   *  file matches the table that was on screen, and the browser handles
   *  the Content-Disposition. */
  auditPage: (f: AuditFilter & { before?: number } = {}) =>
    req<{ next_before: number | null; entries: Record<string, unknown>[] }>('/audit/json' + qs({ ...f })),
  auditCsvUrl: (f: AuditFilter = {}) => '/audit/csv' + qs({ ...f }),
}

/** Decided by the server (app/healthchecks.py). `unused` is not a kind of
 *  healthy: nothing has tried it yet. `off` is not configured, or switched
 *  off. Only `attention` and `failing` need a person. */
export type HealthState = 'ok' | 'attention' | 'failing' | 'unused' | 'off'

export interface HealthBlock {
  state: HealthState
  /** What is wrong, or worth knowing. */
  note?: string | null
  /** What to do about it. */
  fix?: string | null
  last_ok?: string | null
  last_error_at?: string | null
  last_error?: string | null
  last_detail?: string | null
  configured?: boolean
  [k: string]: unknown
}

/** Attempts and failures lately, not since the install. */
export interface RecentRates {
  attempts_1h: number; errors_1h: number
  attempts_24h: number; errors_24h: number
}

/** One line of what needs a person. */
export interface VerdictItem {
  area: string; title: string; state: HealthState
  reason: string; fix: string | null
}

/** One model connection: a provider, an address and a key. */
export interface AiConnection extends HealthBlock {
  id: string
  provider: string
  /** The host, never the path or a credential. */
  endpoint: string
  models: string[]
  /** "site", or the codes of the projects that configure it. */
  used_by: string[]
  /** Null until the first check. */
  reachable: boolean | null
  checked_at: string | null
  check_ms: number | null
  latency_ms: number | null
  requests_1h: number; errors_1h: number
  requests_24h: number; errors_24h: number
  calls_1h: number; tokens_1h: number
  calls_24h: number; tokens_24h: number
  /** Another connection serves the same model, so usage is counted on both. */
  usage_shared: boolean
}

/** One background loop, from app/workers.py. */
export interface WorkerRow extends HealthBlock {
  label: string
  group: 'ai' | 'background'
  what: string
  running: boolean
  last: string | null
  last_at: string | null
}

/** A task the health page can point at. */
export interface HealthTask {
  task_id: number; kind: string; project: string
  ghost: string | null; seconds: number | null; reason: string
  can_unpin?: boolean
}

/** One version, and how much of the fleet is on it.
 *
 *  `parsed` is false for anything that is not semver — an agent old
 *  enough to predate the VERSION file reports `dev`, and a `git
 *  describe` string from before that reports `v0.1.0-14-gdeadbee`.
 *  Those rows sort to the bottom and are shown as unorderable rather
 *  than as the oldest version, because they are not comparable at all. */
export interface GhostVersionRow {
  version: string
  count: number
  /** Whether this is the same version Oddjob itself is running. */
  matches_server: boolean
  /** A `-dev-<commit time>` build. Decided by the server so the view
   *  is not the second place that knows what a dev build looks like. */
  dev: boolean
  parsed: boolean
}

/** What the fleet is running, which is not the same question as what
 *  the newest ghost is running. A fleet split across three versions is
 *  the thing a site admin needs to see; "the newest one is 0.1.0" says
 *  nothing about the two that are not. */
export interface GhostFleetVersions extends HealthBlock {
  /** Newest first. Unparseable versions last — see `parsed`. */
  versions: GhostVersionRow[]
  distinct: number
  /** Ghosts that reported a version. */
  reported: number
  /** Ghosts that have not. Counted separately and never folded into a
   *  bucket: "we do not know" is a third answer. */
  unreported: number
  newest: string | null
  matching_server: number
  server_version: string | null
}

export interface SiteHealth {
  generated_at: string
  /** Only what needs a person, worst first. */
  verdict: {
    state: HealthState; failing: number; attention: number; items: VerdictItem[]
  }
  server: HealthBlock & {
    /** Oddjob's own version, from the VERSION file at the repository
     *  root — the single place a version number is decided. */
    version: string
    /** True when that version carries the `-dev-` marker, i.e. this is
     *  an unreleased build. Stated by the server rather than inferred
     *  from the string here. */
    dev: boolean
    started_at: string; uptime_seconds: number; sse_subscribers: number
    event_loop: HealthBlock & {
      max_5m_ms: number | null; max_1h_ms: number | null
      stalls: number; stall_seconds: number
    }
    disk: HealthBlock & { total?: number; free?: number; free_fraction?: number }
  }
  database: HealthBlock & {
    latency_ms?: number; dialect?: string; url?: string; size?: string
    pool?: { checked_out: number; in_pool: number; limit: number }
    rows?: Record<string, number>
  }
  ai: HealthBlock & {
    connections: AiConnection[]
    by_kind: Array<{ kind: string; last_at: string
                     calls_1h: number; tokens_1h: number
                     calls_24h: number; tokens_24h: number }>
    calls_1h: number; tokens_1h: number; calls_24h: number; tokens_24h: number
    budget_exhausted: string[]
  }
  ai_sessions: HealthBlock & {
    /** kind -> status -> how many. */
    open: Record<string, Record<string, number>>
    ended_24h: Record<string, number>
    approvals_pending: number
    oldest_approval_seconds: number | null
  }
  workers: Record<string, WorkerRow>
  cloud_loop: HealthBlock & {
    accounts: number
    heartbeat: string | null
    autoscale: { last_finished: string | null; last_error: string | null }
  }
  cve_feed: HealthBlock & { label: string; records: number; age_seconds?: number | null; synced?: string }
  exploit_feed: HealthBlock & { label: string; records: number; age_seconds?: number | null; synced?: string }
  slack: HealthBlock & RecentRates & { enabled: boolean }
  slack_socket: { connected: boolean; last: string | null }
  smtp: HealthBlock & RecentRates & { host?: string | null }
  /** MaxMind GeoLite2. `configured` is the licence key being present, which
   *  is not the same as a download ever having worked. */
  maxmind: HealthBlock & {
    configured: boolean
    enabled: boolean
    editions: string[]
    /** What is on disk, with when each file was downloaded. */
    databases: Record<string, { size: number; built: string }>
  }
  ghosts: HealthBlock & {
    /** Heard from in the last day and switched on; the rest are counted. */
    ghosts: Array<{ id: number; name: string; state: string; last_seen: string | null
                    age_seconds: number | null; missing_tools: string | null
                    running: number
                    /** Null when the ghost has never reported one. */
                    version: string | null }>
    active: number
    not_listed: { disabled: number; silent_over_a_day: number; never_connected: number }
    by_state: Record<string, number>
    queue: Record<string, number>
    queued_over_an_hour: number
    /** Old work in a project nothing has moved in: the fault case. */
    queued_stalled?: number
    /** Old work the ghosts are still getting through. */
    queued_backlog?: number
    completed_last_hour?: number
    versions: GhostFleetVersions
  }
  waiting_work: HealthBlock & { count: number; tasks: HealthTask[] }
  stuck_work: HealthBlock & { count: number; tasks: HealthTask[] }
  task_failures: HealthBlock & {
    done_1h: number; failed_1h: number; done_24h: number; failed_24h: number
    by_kind: Array<{ kind: string; done_1h: number; failed_1h: number
                     done_24h: number; failed_24h: number; rate_24h: number
                     reasons: Array<{ reason: string; count: number }> }>
  }
  imports: HealthBlock & {
    queued: number; running: number; failed_24h: number
    results_pending: number; results_failed_24h: number
    oldest_pending_seconds: number | null
  }
  audit: HealthBlock & { newest: string | null; age_seconds?: number | null; retain_days?: unknown }
  /** 24 hours of history for the services that have any, oldest point
   *  first and every bucket present including the empty ones. Keyed
   *  by the same service names the rows above use. */
  series: Record<string, Array<{
    t: string; ok: number; errors: number
    /** Null for a bucket nobody measured in — a gap, not a zero. */
    latency: number | null
    samples: number
  }>>
}

export interface AuditFilter {
  q?: string
  source?: string
  username?: string
  project?: string
  action?: string
  hours?: number
  limit?: number
  before?: number
}

export interface AuditEntry {
  id: number
  at: string
  source: string
  action: string
  username: string | null
  ip: string | null
  method: string | null
  path: string | null
  status: number | null
  ms: number | null
  project: string | null
  detail: string | null
}

export interface AuditPage {
  retain_days: number
  source: string | null
  count: number
  /** `null` when this is the last page. */
  next_before: number | null
  entries: AuditEntry[]
}

/** The violation report, shared by the read and the apply. */
export interface ScopeApplyResult {
  project: string
  trash_ids: number[]
  scope_defined: boolean
  violations: Array<{
    id: number
    host: string
    ip_address: string | null
    /** 'barred' — on the out-of-scope list, nothing may touch it.
     *  'outside' — an in-scope list exists and this is not on it, so it
     *  could not be added today. The two want different answers. */
    verdict: 'barred' | 'outside'
    reason: string
    services: number; vulns: number; pocs: number
  }>
  action: string
  removed: string[]
  detail: string
}

export interface DecepticonState {
  enabled: boolean
  token_prefix: string | null
  /** Only in the answer that created it. */
  token: string | null
  last_sync_at: string | null
  files: number
  findings: number
  unmatched: number
}
export interface DecepticonFile {
  id: number; engagement: string; path: string; size: number; note: string; updated_at: string
}
