import { req } from './api'

/** One in-scope host's coverage, mirroring backend `schemas.CoverageRow`. */
export interface CoverageRow {
  host: string
  /** Legacy wire names; the view explains evidence, not a safety verdict. */
  state: string
  intents: number
  facts: number
  findings: number
  attempts: number
  hands_on_minutes: number | null
  timed_attempts: number
  intel_files: number
  http_captures: number
  open_services: number
  known_urls: number
  outcomes: Record<string, number>
  techniques: string[]
  sweep_scanners: string[]
  tcp_ports: number
  udp_ports: number
  last_attempt_at: string | null
  last_sweep_at: string | null
  last_scan_at: string | null
  last_test_at: string | null
  last_fact_at: string | null
}

/** The coverage ledger for one project, from `GET /api/exploration/coverage`. */
export interface CoverageOut {
  total_in_scope: number
  tested: number
  untested: number
  with_attempts: number
  open_services: number
  known_urls: number
  rows: CoverageRow[]
  truncated: boolean
}

/** One exploration node, mirroring backend `schemas.NodeOut`. */
export interface Node {
  id: number
  project_id: number
  session_id: number | null
  /** "goal" | "intent" | "fact" | "finding" */
  node_type: string
  title: string
  detail: string | null
  outcome: string | null
  source: string
  actor: string | null
  logbook_id: number | null
  vuln_id: number | null
  task_id: number | null
  created_at: string | null
  updated_at: string | null
}

/** One typed edge, mirroring backend `schemas.EdgeOut`. */
export interface Edge {
  id: number
  src_id: number
  dst_id: number
  /** "spawns" | "derived_from" | "yields" | "proves" | "refutes" */
  edge_type: string
}

/** One asset a node touched, mirroring backend `schemas.AnchorOut`. */
export interface Anchor {
  id: number
  node_id: number
  target_id: number
  host: string | null
  service_id: number | null
  web_id: number | null
  endpoint: string | null
}

/** The lineage graph, from `GET /api/exploration/lineage`. */
export interface LineageOut {
  nodes: Node[]
  edges: Edge[]
  anchors: Anchor[]
  truncated: boolean
}

/** An open direction, mirroring backend `schemas.FrontierIntent`. */
export interface FrontierIntent {
  node_id: number
  title: string
  session_id: number | null
  host: string | null
  goal_title: string | null
  created_at: string | null
  age_hours: number
}

/** An in-scope host with no fact/finding yet (`schemas.FrontierAsset`). */
export interface FrontierAsset {
  host: string
  target_id: number
  intents: number
  scanned: boolean
  reason: string
}

/** A host whose only attempts were inconclusive (`schemas.FrontierFact`). */
export interface FrontierFact {
  host: string
  target_id: number
  inconclusive_facts: number
  last_fact_at: string | null
}

/** The frontier, from `GET /api/exploration/frontier` -- the planner's
 *  read contract: what is unexplored or worth doing next. */
export interface FrontierOut {
  project: string
  generated_at: string
  open_intents: FrontierIntent[]
  untested_assets: FrontierAsset[]
  stale_facts: FrontierFact[]
  counts: Record<string, number>
  truncated: boolean
}

export const explorationApi = {
  coverage: (project: string) => req<CoverageOut>(
    `/api/exploration/coverage?${new URLSearchParams({ project })}`),
  /** `threads` narrows it to what those AI threads recorded. */
  lineage: (project: string, host?: string, threads: number[] = []) => req<LineageOut>(
    `/api/exploration/lineage?${new URLSearchParams([
      ['project', project], ...(host ? [['host', host]] : []),
      ...threads.map((t) => ['session_id', String(t)])])}`),
  frontier: (project: string, limit = 50) => req<FrontierOut>(
    `/api/exploration/frontier?${new URLSearchParams({
      project, limit: String(limit) })}`),
}
