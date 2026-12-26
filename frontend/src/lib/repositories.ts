import { ApiError, req } from './api'
import { push } from './route'

export const SCANNERS = ['semgrep', 'trufflehog', 'osv'] as const
export type Scanner = (typeof SCANNERS)[number]
export const SCANNER_LABEL: Record<string, string> = {
  semgrep: 'Code patterns (semgrep)', trufflehog: 'Secrets (trufflehog)',
  osv: 'Vulnerable dependencies (OSV)', map: 'Code map',
}
export const PROVIDER_LABEL: Record<string, string> = {
  github: 'GitHub', gitlab: 'GitLab', bitbucket: 'Bitbucket', azure: 'Azure DevOps',
  git: 'Git server', upload: 'Uploaded archive',
}
export const ACCESS_LABEL: Record<string, string> = {
  public: 'Public', client_provided: 'Provided by the client',
  credential_found: 'Credential found', exposed_git: 'Exposed .git directory',
}
export const STATUS_LABEL: Record<string, string> = {
  new: 'Not pulled', queued: 'Waiting', pulling: 'Pulling', ready: 'Ready', failed: 'Failed',
}

export interface RepositoryRow {
  id: number; project_code: string; provider: string; url: string; owner: string | null; name: string
  visibility: string; default_branch: string | null; access: string; notes: string | null
  authorized_basis: string | null; authorized_by: string | null; authorized_at: string | null
  credential: string | null; ref: string | null; full_history: boolean
  status: string; status_detail: string | null; commit: string | null; committed_at: string | null
  commits: number | null; size_bytes: number; file_count: number; skipped: Record<string, number>
  pulled_at: string | null; created_by: string | null; created_at: string; findings: number
}
export interface GhostChoice { id: number; name: string; address: string | null }
export interface PullRow {
  id: number; via: string; source: string | null; source_ip: string | null; ref: string | null
  full_history: boolean; status: string; error: string | null; commit: string | null
  previous_commit: string | null; changed_files: number | null; requested_by: string | null
  created_at: string; finished_at: string | null
}
export interface ScanRow {
  id: number; tool: string; commit: string | null; changed_only: boolean; history: boolean; status: string
  detail: string | null; files: number | null; findings: number | null; new_findings: number | null
  requested_by: string | null; created_at: string; finished_at: string | null
}
export interface RepoLink {
  id: number; target_id: number | null; host: string | null; software_id: number | null; software: string | null
}
export interface RepositoryDetail extends RepositoryRow {
  web_url: string | null; refusal: string | null; confirmable: boolean
  pulls: PullRow[]; scans: ScanRow[]; links: RepoLink[]; leads: Record<string, number>
  dependencies: number; ghosts: GhostChoice[]; scanned_automatically: boolean
  /** Which model would read the source, and why it may not. */
  source_model: { provider: string | null; model: string | null; local: boolean; fallbacks: string[]; refusal: string | null }
}
export interface RepoCheck {
  provider: string; url: string; owner: string | null; name: string; scheme: string; host: string
  in_scope: boolean; confirmable: boolean; why: string; existing_id: number | null
  ghosts: GhostChoice[]; server_can_fetch: boolean
}
export interface FileEntry { name: string; path: string; kind: 'dir' | 'file'; size?: number; files?: number }
export interface FileRead {
  path: string; size: number; commit: string | null; binary: boolean; start: number; lines: string[]
  total_lines: number; truncated?: boolean; web_url: string | null
  findings: { id: number; line: number | null; title: string; severity: string }[]
}
export interface SearchResult {
  matches: { path: string; line: number | null; text: string | null }[]; files_read: number; cut: string | null
}
export interface RepoFinding {
  id: number; title: string; severity: string; status: string; triage: string; scanner: string | null
  file_path: string | null; line_number: number | null; repo_commit: string | null
  triage_commit: string | null; recheck_commit: string | null
}
export interface Dependency {
  id: number; ecosystem: string; name: string; version: string; file_path: string; advisories: string[] | null
}
export interface Lead {
  id: number; kind: string; value: string; detail: string | null; file_path: string; line_number: number | null
  state: string; target_id: number | null; scope: 'in' | 'out' | null
}
export interface CredentialIn {
  kind: 'token' | 'deploy_key'; username?: string; secret?: string; credential_id?: number; ssh_host_key?: string
}
export interface PullIn {
  via: 'auto' | 'ghost' | 'server'; agent_id?: number; ref?: string | null; full_history: boolean; then_scan: string[]
}

const params = (o: Record<string, string | number>) => `?${new URLSearchParams(
  Object.entries(o).map(([k, v]) => [k, String(v)]))}`
const post = <T>(path: string, body: unknown) => req<T>(path, { method: 'POST', body: JSON.stringify(body) })
const at = (id: number, rest = '') => `/api/repositories/${id}${rest}`

export const repositoriesApi = {
  list: (project: string, by: { target_id?: number; software_id?: number } = {}) =>
    req<RepositoryRow[]>('/api/repositories' + params({ project, ...by })),
  get: (id: number) => req<RepositoryDetail>(at(id)),
  check: (project: string, url: string, access: string) =>
    post<RepoCheck>('/api/repositories/check' + params({ project }), { url, access }),
  add: (project: string, body: Record<string, unknown>) =>
    post<RepositoryRow>('/api/repositories' + params({ project }), body),
  upload: async (project: string, file: File, fields: Record<string, string>) => {
    const form = new FormData()
    for (const [k, v] of Object.entries(fields)) form.append(k, v)
    form.append('file', file, file.name)
    const res = await fetch('/api/repositories/upload' + params({ project }), {
      method: 'POST', body: form, credentials: 'same-origin', headers: { Accept: 'application/json' } })
    if (!res.ok) {
      let msg = `${res.status} ${res.statusText}`
      try { const b = await res.json(); if (b?.detail) msg = String(b.detail) } catch { /* keep the status */ }
      throw new ApiError(res.status, msg)
    }
    return res.json() as Promise<RepositoryRow>
  },
  edit: (id: number, body: Record<string, unknown>) =>
    req<RepositoryRow>(at(id), { method: 'PATCH', body: JSON.stringify(body) }),
  authorize: (id: number) => post<RepositoryRow>(at(id, '/authorize'), {}),
  remove: (id: number, confirm: string) => req<{ findings_kept: number }>(at(id) + params({ confirm }), { method: 'DELETE' }),
  pull: (id: number, body: PullIn) => post<{ id: number }>(at(id, '/pull'), body),
  scan: (id: number, body: { tools: string[]; changed_only: boolean; history: boolean }) => post(at(id, '/scan'), body),
  files: (id: number, path: string) => req<{ entries: FileEntry[] }>(at(id, '/files') + params({ path })),
  file: (id: number, path: string, start: number) =>
    req<FileRead>(at(id, '/file') + params({ path, start, count: PAGE_LINES })),
  search: (id: number, q: string) => req<SearchResult>(at(id, '/search') + params({ q })),
  findings: (id: number) => req<RepoFinding[]>(at(id, '/findings')),
  dependencies: (id: number) => req<Dependency[]>(at(id, '/dependencies')),
  leads: (id: number) => req<Lead[]>(at(id, '/leads')),
  lead: (id: number, lead: number, action: 'link' | 'queue' | 'dismiss' | 'reset') =>
    post(at(id, `/leads/${lead}`), { action }),
  test: (id: number, target_id: number) => post<{ session_id: number; host: string }>(at(id, '/test'), { target_id }),
  link: (id: number, body: { target_id?: number; software_id?: number; host?: string }) => post(at(id, '/links'), body),
  unlink: (id: number, link: number) => req<void>(at(id, `/links/${link}`), { method: 'DELETE' }),
}

export const PAGE_LINES = 2000
/** The first line of the page a line is on. */
export const pageStart = (line: number) => Math.floor((Math.max(1, line) - 1) / PAGE_LINES) * PAGE_LINES + 1

/** Go to a repository, or to a line of one of its files. */
export function openRepository(project: string, id: number, file?: string | null, line?: number | null) {
  push({ view: 'repositories', project, expand: String(id), tab: file ? 'files' : undefined,
    repoFile: file ?? undefined, repoLine: file && line ? line : undefined })
}

export const shortCommit = (c: string | null | undefined) => (c ? c.slice(0, 10) : '—')

/** Who the provider will see the request come from. */
export function pullOrigin(choice: string, ghosts: GhostChoice[], serverCan: boolean): string {
  const say = (g: GhostChoice) => `Ghost ${g.name}` + (g.address ? ` (${g.address})` : ', whose public address is not known')
  if (choice === 'server') return 'The provider will see this Oddjob server\'s address.'
  if (choice === 'auto') {
    if (ghosts.length) return `The provider will see ${say(ghosts[0])}.`
    return serverCan ? 'No Ghost is online, so the provider will see this Oddjob server\'s address.'
      : 'This needs a Ghost, and none is online.'
  }
  const g = ghosts.find((x) => String(x.id) === choice)
  return g ? `The provider will see ${say(g)}.` : 'That Ghost is no longer online.'
}
