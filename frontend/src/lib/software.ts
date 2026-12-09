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
export interface SoftwareDeployment {
  id: string; endpoint: string; version: string; confidence: number | null
  basis: string; reasoning: string; unknowns: string; assessed_by: string; assessed_at: string
  evidence_ids: string[]; intelligence: RowIntelligence
}
export interface SoftwareRecord {
  id: number; project_code: string; revision: number
  dossier: { name: string; sample: boolean; deployments: SoftwareDeployment[]; [key: string]: unknown }
}
export interface SoftwareDeploymentRow {
  id: string; software_id: number; deployment_id: string; software: string
  version: string; confidence: number | null; target: string; project_code: string
  confidence_by: string; template_id: string | null; template_revision: string | null
  template_has_result: boolean; source_count: number; binary_count: number
}
export const softwareApi = {
  deployments: async (project: string | null) => {
    const items: SoftwareDeploymentRow[] = []
    const params = new URLSearchParams({ limit: '1000' })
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
  get: (id: number) => req<SoftwareRecord>(`/api/software/${id}`),
  save: (record: SoftwareRecord, dossier: SoftwareRecord['dossier']) => req<SoftwareRecord>(
    `/api/software/${record.id}`, { method: 'PUT', body: JSON.stringify({ revision: record.revision, dossier }) }),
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
