/** AI source checks: a model reads a pulled repository. See routers/sourcechecks.py. */
import { req } from './api'

export interface CheckRow {
  slug: string; name: string; description: string; category: string; noise: string
  references: string[]; built_in: boolean; state: 'on' | 'off' | 'draft'
  created_by: string | null; reviewed_by: string | null
}
export interface Estimate {
  checks?: number; checks_total?: number; files?: number; files_total?: number; files_unchanged?: number
  files_too_large?: number; conversations?: number; passes?: number; tokens?: number
}
export interface Coverage {
  files_read: number; files_planned: number; files_unchanged: number; files_total: number
  checks_finished: number; checks_cut_short: string[]; checks_failed: string[]
  not_read_again: number; not_seen: number[]
}
export interface RunRow {
  id: number; status: string; detail: string | null; commit: string | null; changed_only: boolean
  passes: number; token_cap: number; tokens_used: number; estimate: Estimate; coverage: Coverage | null
  model: string | null; requested_by: string | null; confirmed_by: string | null
  created_at: string; finished_at: string | null; conversations: number; conversations_done: number
}
export interface Reported {
  id: number; title: string; file_path: string; line_number: number; quote: string; explanation: string
  severity: string; cvss_vector: string | null; checks: string[]; passes: number[]
  verdict: 'confirmed' | 'refuted' | 'unsure' | null; reason: string | null; fix: string | null; vuln_id: number | null
}
export interface RunDetail extends RunRow {
  skipped: { slug: string; name: string; why: string }[]
  reported: Reported[]
  rechecked: { vuln_id: number | null; status: string; detail: string | null }[]
}

const BASE = '/api/source-checks'
const send = <T>(method: string, path: string, body?: unknown) =>
  req<T>(BASE + path, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
const of = (project: string) => `?project=${encodeURIComponent(project)}`
const one = (project: string, slug: string) => `/check/${encodeURIComponent(slug)}${of(project)}`

export const sourceChecksApi = {
  list: (project: string) => req<{ items: CheckRow[]; source: { upstream: string; commit: string; license: string } }>(BASE + of(project)),
  get: (project: string, slug: string) => req<{ definition: string; built_in: boolean; state: string }>(BASE + one(project, slug)),
  save: (project: string, definition: string) => send<CheckRow>('POST', of(project), { definition }),
  state: (project: string, slug: string, state: 'on' | 'off') => send('PUT', one(project, slug), { state }),
  remove: (project: string, slug: string) => send<void>('DELETE', one(project, slug)),
  draft: (project: string, vuln_id: number) => send<{ slug: string }>('POST', `/draft${of(project)}`, { vuln_id }),
  runs: (repository_id: number) => req<RunRow[]>(`${BASE}/runs?repository_id=${repository_id}`),
  run: (id: number) => req<RunDetail>(`${BASE}/runs/${id}`),
  estimate: (body: { repository_id: number; passes: number; token_cap?: number; fresh: boolean }) => send<RunRow>('POST', '/runs', body),
  start: (id: number, confirm_tokens: number) => send<RunRow>('POST', `/runs/${id}/start`, { confirm_tokens }),
  stop: (id: number) => send<RunRow>('POST', `/runs/${id}/stop`),
  file: (id: number, candidate: number) => send<{ vuln_id: number }>('POST', `/runs/${id}/file/${candidate}`),
}

export const RUN_LABEL: Record<string, string> = {
  planning: 'Estimating', estimated: 'Waiting for you', running: 'Running', paused: 'Paused',
  done: 'Finished', stopped: 'Stopped', failed: 'Failed',
}
export const VERDICT_LABEL: Record<string, string> = {
  confirmed: 'Confirmed in code', refuted: 'Disproved', unsure: 'Unsure',
}
export const NEW_CHECK = `---
slug: my-check
name: My check
description: What it looks for, in a sentence.
noiseTier: normal
where:
  extensions: [py]
  preFilter:
    - regex: 'pattern for the line to start from'
      label: what it is
references: [CWE-000]
---

What the mistake is, how to follow it through the code, what makes it real,
and what to ignore.
`

const n = (v: number | undefined) => (v ?? 0).toLocaleString('en-US')

/** What a run would do, in one sentence a person can agree to. */
export function estimateText(e: Estimate, cap: number): string {
  if (!e.conversations) return 'There is nothing new to read: every file the checks look at was read before and has not changed.'
  const over = (e.tokens ?? 0) > cap
  return `${n(e.checks)} of ${n(e.checks_total)} checks apply and would read ${n(e.files)} of ${n(e.files_total)} files in `
    + `${n(e.conversations)} conversations${(e.passes ?? 1) > 1 ? ` (${e.passes} passes)` : ''}, about ${n(e.tokens)} tokens. `
    + (over ? `The limit is ${n(cap)}, so some of it will not be read.` : `It stops at ${n(cap)}.`)
}

/** What a finished run did not look at. Empty when nothing was left out. */
export function gaps(c: Coverage, e: Estimate): string[] {
  const out: string[] = []
  if (c.files_read < c.files_planned) out.push(`${n(c.files_planned - c.files_read)} planned files were not read.`)
  if (c.checks_cut_short.length) out.push(`Reached the token limit or stopped before finishing: ${c.checks_cut_short.join(', ')}.`)
  if (c.checks_failed.length) out.push(`The model did not answer for part of: ${c.checks_failed.join(', ')}.`)
  if (c.not_read_again) out.push(`${n(c.not_read_again)} reports were not read a second time.`)
  if (e.files_too_large) out.push(`${n(e.files_too_large)} files were too large or not reached by the survey.`)
  return out
}
