import { allPages } from './tableExport'
import { req } from './api'

export interface VersionKnowledge {
  kind: 'exact' | 'family' | 'range' | 'candidates'
  values: string[]
  minimum: string; maximum: string
  minimum_inclusive: boolean; maximum_inclusive: boolean
}
export interface ResearchArtifact {
  id: string; filename: string; description: string; content: string
  added_by: string; added_at: string
}
export interface Interpretation {
  matcher: string; knowledge: VersionKnowledge; confidence: number | null
  confidence_basis: string; reasoning: string
}
export interface VersionTemplate {
  id: string; name: string; revision: string; yaml: string
  description: string; source_url: string
  interpretations: Interpretation[]; validation: string
  submitted_by: string; submitted_at: string
}
export interface VersionRun {
  id: string; template_id: string; outcome: 'matched' | 'no_match' | 'could_not_test'
  matchers: string[]; extracted_values: string[]; output: string; conclusion: string
  ran_at: string; artifact_ids: string[]
}
export interface VersionAssessment {
  id: string; run_id: string; matcher: string; limitations: string
}
export interface RelatedLink {
  id: string; kind: 'source' | 'binary' | 'intel'; title: string; url: string; description: string
}
export interface RowIntelligence {
  related_links: RelatedLink[]
  artifacts: ResearchArtifact[]; templates: VersionTemplate[]; runs: VersionRun[]
  assessments: VersionAssessment[]; current_assessment_id: string | null
}
export const DOCUMENTATION_LABELS = {
  not_started: 'Not started', in_progress: 'In progress', blocked: 'Blocked',
  documented: 'Documented', not_applicable: 'Not applicable',
} as const
export type DocumentationStatus = keyof typeof DOCUMENTATION_LABELS
export interface Documentation {
  status: DocumentationStatus; notes: string; updated_by: string; updated_at: string | null
}
export interface SoftwareEvidence {
  id: string; title: string; kind: 'observation' | 'inference' | 'operator_report'
  source: string; claim: string; detail: string; recorded_at: string
}
export interface SoftwareDeployment {
  id: string; endpoint: string; version: string; confidence: number | null
  basis: string; reasoning: string; unknowns: string; assessed_by: string; assessed_at: string
  evidence_ids: string[]; intelligence: RowIntelligence
  documentation: Documentation
}
export interface SoftwareRecord {
  id: number; project_code: string; revision: number
  dossier: { name: string; vendor: string; sample: boolean; deployments: SoftwareDeployment[];
    evidence: SoftwareEvidence[]; [key: string]: unknown }
}
export interface SoftwareCatalogRow {
  id: number; project_code: string; name: string; vendor: string; deployments: number; documented: number
}
export interface SoftwareDeploymentRow {
  id: string; software_id: number; deployment_id: string; software: string
  version: string; reported_version?: string; confidence: number | null; target: string; project_code: string
  confidence_by: string; template_id: string | null; template_revision: string | null
  template_has_result: boolean; source_count: number; binary_count: number
  documentation_status: DocumentationStatus
}
export interface SoftwareVersionRow {
  id: string; software_id: number; software: string; vendor: string; version: string; pages: number; project_code: string
}
export interface ExposureCve {
  cve: string; verdict: string; cvss: number | null; severity: string | null
  kev: boolean | null; kev_added: string | null; epss: number | null
  summary: string; ranges_recorded: boolean; exploit?: boolean
}
export interface ExposureEndpoint {
  host: string; port: number | null; endpoint: string; label: string
  version_raw: string; distro: string; confidence: string; best_source: string
  sources: string[]; conflicting_versions: string[]; observed_at: string | null
  software_id: number | null; deployment_id: string | null
}
export interface ConfirmTask { kind: string; args: Record<string, unknown>; note: string }
export interface ExposureRow {
  id: string; key: string; product: string; product_key: string; vendor: string
  category: string; identity: string; cpe: string[]
  version: string; version_kind: string; version_confidence: string
  hosts: string[]; endpoints: ExposureEndpoint[]; noise: boolean
  affected: ExposureCve[]; affected_total: number; indeterminate: ExposureCve[]
  product_level_cves: number; ranges_missing: number
  exploits: { edb_id: number; title: string; type: string | null; verified: boolean; cves: string[] }[]
  kev: boolean; max_cvss: number | null; priority: number; tier: string; reasons: string[]
  confirm: ConfirmTask | null
}
export interface ExposureResult {
  items: ExposureRow[]; total: number; hidden_noise: number; caveat: string
  /** When the served ranking was read (database time); the server caches it per
   *  project and it is never older than `max_staleness_s` (#538). `stale`: scanner
   *  writes have landed since and a background rebuild is catching up (#545). */
  computed_at?: string; cached?: boolean; stale?: boolean; max_staleness_s?: number
  rebuild_interval_s?: number
  summary: { groups: number; with_affected_cves: number; kev: number; version_unknown: number; ranges_missing: boolean }
}
export const softwareApi = {
  catalog: (project: string | null) => req<{ items: SoftwareCatalogRow[]; total: number }>(
    `/api/software${project ? `?${new URLSearchParams({ project })}` : ''}`),
  exposure: async (project: string, includeNoise: boolean) => {
    const params = new URLSearchParams({ project, include_noise: String(includeNoise), limit: '5000' })
    const out = await req<ExposureResult>(`/api/software/exposure?${params}`)
    return { ...out, items: out.items.map(i => ({ ...i, id: i.key })) }
  },
  /** Every group of the ranking, past what one response holds. */
  exposureAll: (project: string, includeNoise: boolean) => allPages(async (limit, offset) => {
    const params = new URLSearchParams({ project, include_noise: String(includeNoise),
      limit: String(limit), offset: String(offset) })
    const out = await req<ExposureResult>(`/api/software/exposure?${params}`)
    return { items: out.items.map(i => ({ ...i, id: i.key })), total: out.total }
  }),
  /** Queue a confirmation through the ordinary task route: the scope
   *  gate and rules of engagement are applied there, not here. */
  queueConfirm: (project: string, task: ConfirmTask) => req<{ id: number; warning?: string | null }>(
    `/api/ghosts/tasks?${new URLSearchParams({ project })}`,
    { method: 'POST', body: JSON.stringify({ kind: task.kind, args: task.args, priority: 'high' }) }),
  deployments: async (project: string | null) => {
    const items: SoftwareDeploymentRow[] = []
    // Page at the endpoint's maximum, not 1000. The inventory view needs every
    // row, and each page request rebuilds the whole project's list server-side,
    // so a small page size multiplied the server work by the page count -- a
    // project with 17k deployments made ~18 round trips and the table sat on a
    // loading state until the last one landed. At 10000 that is 2 requests, and
    // the second is a cache hit (see list_deployments).
    const params = new URLSearchParams({ limit: '10000' })
    if (project) params.set('project', project)
    let offset: number | null = 0
    do {
      params.set('offset', String(offset))
      const page: { items: SoftwareDeploymentRow[]; next_offset: number | null } = await req(
        `/api/software/deployments?${params}`)
      items.push(...page.items)
      offset = page.next_offset
    } while (offset !== null)
    return { items, total: items.length }
  },
  versions: (project: string | null) => req<{ items: SoftwareVersionRow[]; total: number }>(
    `/api/software/versions${project ? `?${new URLSearchParams({ project })}` : ''}`),
  versionPages: (softwareId: number, version: string, search: string, limit: number) =>
    req<{ items: SoftwareDeploymentRow[]; total: number }>(`/api/software/versions/pages?${new URLSearchParams({
      software_id: String(softwareId), version, search, limit: String(limit) })}`),
  get: (id: number) => req<SoftwareRecord>(`/api/software/${id}`),
  save: (record: SoftwareRecord, dossier: SoftwareRecord['dossier']) => req<SoftwareRecord>(
    `/api/software/${record.id}`, { method: 'PUT', body: JSON.stringify({ revision: record.revision, dossier }) }),
  saveDocumentation: (record: SoftwareRecord, deploymentId: string, status: DocumentationStatus, notes: string) => req(
    `/api/software/${record.id}/intel`, { method: 'PATCH', body: JSON.stringify({
      revision: record.revision, deployment_id: deploymentId, change: { kind: 'documentation', status, notes },
    }) }),
}
export function currentAssessment(intel: RowIntelligence) {
  const assessment = intel.assessments.find(a => a.id === intel.current_assessment_id)
  const run = intel.runs.find(r => r.id === assessment?.run_id)
  const template = intel.templates.find(t => t.id === run?.template_id)
  const interpretation = template?.interpretations.find(i => i.matcher === assessment?.matcher)
  return assessment && run && template && interpretation ? { assessment, run, template, interpretation } : null
}
export function downloadText(filename: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }))
  const anchor = document.createElement('a')
  anchor.href = url; anchor.download = filename; anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
