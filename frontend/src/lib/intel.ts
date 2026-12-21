import { ApiError, req } from './api'
import { parse, push } from './route'

// A failed refresh invalidates the displayed snapshot. A failed continuation
// can leave earlier pages visible, unless the server says they are unavailable.
export function canShowIntelPages(query: { isError: boolean; isFetchNextPageError: boolean; error: unknown }): boolean {
  return !query.isError || (query.isFetchNextPageError &&
    !(query.error instanceof ApiError && [401, 403, 404, 410].includes(query.error.status)))
}

export interface IntelPage<T> {
  items: T[]; next_cursor: string | null; more: boolean; readme_preview?: string
}
export interface IntelFile {
  type?: 'file'; path: string; file_id: number | null; target_id: number; host: string
  projects: string[]; version: string; title?: string; summary?: string
  bytes?: number; updated_at?: string; revision?: number | null
  system?: boolean; read_only?: boolean
}
export interface IntelDirectory { type: 'directory'; path: string }
export interface IntelRevision {
  revision: number; version: string; path: string; operation: string
  file_id?: number
  actor?: string | null; source?: string; created_at?: string; reason?: string | null
}
export type IntelLine = [number, string]
export interface IntelRead extends IntelFile {
  lines: IntelLine[]; next_line: number | null; next_char_offset: number | null; more: boolean
}
export interface IntelHit extends IntelFile { file_id: number; lines?: IntelLine[]; matching_lines?: number[]; more_in_file?: boolean }
export interface IntelChanged { path: string; file_id: number; version: string; target_id?: number }
export type IntelLocator = { path: string } | { file_id: number }
export interface IntelPosition { start_line?: number; char_offset?: number }
export type IntelChange = { expected: string } & (
  { op: 'put'; path: string; body: string } |
  { op: 'move'; path: string; destination: string } |
  { op: 'remove'; path: string } |
  { op: 'restore'; file_id: number; revision: number; destination?: string }
)
export interface IntelFind { path: string; name?: string; path_glob?: string }
export interface IntelGrep {
  path?: string; pattern: string; mode: 'fixed' | 'regex'; ignore_case?: boolean
  files_only?: boolean; context?: number; glob?: string
}
type BackfillRow = { source?: string; origin_key?: string; path: string; status: string; preview?: string; body?: string }
interface BackfillWire {
  items?: BackfillRow[]; candidates?: BackfillRow[]
  changed: IntelChanged[]; warnings: string[]
}

function request<T>(endpoint: string, query: Record<string, string | number | undefined>, init?: RequestInit) {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined) params.set(key, String(value))
  }
  return req<T>(`/api/intel${endpoint}${params.size ? '?' + params : ''}`, init)
}
const post = (body: object): RequestInit => ({ method: 'POST', body: JSON.stringify(body) })

export const intelApi = {
  ls: <T>(path: string, project?: string, cursor?: string, signal?: AbortSignal, file_id?: number) =>
    request<IntelPage<T>>('/ls', file_id ? { file_id, project, cursor } : { path, project, cursor }, { signal }),
  read: (at: IntelLocator, project?: string, position?: IntelPosition, revision?: number, signal?: AbortSignal) =>
    request<IntelRead>('/read', { ...at, ...position, revision, project }, { signal }),
  find: (body: IntelFind, project?: string, cursor?: string, signal?: AbortSignal) =>
    request<IntelPage<IntelHit>>('/find', { project }, { ...post({ ...body, cursor }), signal }),
  grep: (body: IntelGrep, project?: string, cursor?: string, signal?: AbortSignal) =>
    request<IntelPage<IntelHit>>('/grep', { project }, { ...post({ ...body, cursor }), signal }),
  backlinks: (target_id: number, finding_id: number, project: string, cursor?: string, signal?: AbortSignal) =>
    request<IntelPage<IntelHit>>('/backlinks', { target_id, finding_id, project, cursor }, { signal }),
  change: (target: number, project: string, change: IntelChange, reason?: string) =>
    request<{ changed: IntelChanged[]; warnings?: string[] }>(`/${target}/changes`, { project }, post({ changes: [change], reason })),
  backfill: async (target: number, project: string, body: { notes: boolean; finding_ids: number[]; apply: boolean }) => {
    const data = await request<BackfillWire>(`/${target}/backfill`, { project }, post(body))
    return { ...data, items: (data.items ?? data.candidates ?? []).map((row) => ({
      path: row.path, status: row.status, source: row.source ?? row.origin_key, preview: row.preview ?? row.body,
    })) }
  },
  purge: (target: number, file: number, project: string, expected: string) =>
    request<void>(`/${target}/files/${file}`, { project, expected }, { method: 'DELETE' }),
}

export const intelRoot = (target: number) => `/targets/${target}/intel/`
export const INTEL_GUIDE = 'AGENTS.md'
export const isIntelSystem = (file: IntelFile) => file.system === true || file.version === 'system'
export const isIntelReadOnly = (file: IntelFile) => file.read_only === true || isIntelSystem(file)
export const intelConflict = (err: unknown) => err instanceof ApiError && err.status === 409
export const intelNextPage = (page: IntelPage<unknown>) => page.next_cursor ?? undefined

export function openTargetIntel(project: string, file: Pick<IntelFile, 'host' | 'target_id'> & { file_id?: number | null }, line?: number) {
  const route = parse(window.location.pathname, window.location.search)
  push({ ...route, project, host: file.host, port: undefined, protocol: undefined, finding: undefined,
    intelTarget: file.target_id, intelFile: file.file_id ?? undefined, intelLine: line })
}

export function intelReadNext(page: IntelRead): IntelPosition | undefined {
  if (page.more && page.next_line != null) {
    return { start_line: page.next_line, char_offset: page.next_char_offset ?? undefined }
  }
}

/** Stitch sliced lines without adding a newline at a character continuation. */
export function intelLines(pages: IntelRead[]): IntelLine[] {
  const lines: IntelLine[] = []
  for (const page of pages) {
    for (const [n, text] of page.lines) {
      const last = lines.at(-1)
      if (last?.[0] === n) last[1] += text
      else lines.push([n, text])
    }
  }
  return lines
}

/** A write needs every byte of the same head, never a snippet or mixed versions. */
export async function readIntelBody(at: IntelLocator, project: string, revision?: number, signal?: AbortSignal) {
  const first = await intelApi.read(at, project, undefined, revision, signal)
  const pages = [first]
  while (pages.at(-1)!.more) {
    const next = intelReadNext(pages.at(-1)!)
    if (!next || pages.length >= 512) throw new Error('The server did not return a complete document. No change was made.')
    const page = await intelApi.read(at, project, next, revision, signal)
    if (page.version !== first.version || page.path !== first.path) {
      throw new ApiError(409, 'The document changed while reading it. Reload before editing.')
    }
    pages.push(page)
  }
  let body = intelLines(pages).map(([, line]) => line).join('\n')
  const bytes = new TextEncoder().encode(body).length
  // A trailing LF ends the last numbered line, but does not add a row.
  if (first.bytes === bytes + 1) body += '\n'
  else if (first.bytes != null && bytes !== first.bytes) {
    throw new Error('The server did not return the exact document text. No change was made.')
  }
  return { ...first, body }
}

/** A compact, bounded diff; unchanged prefix and suffix need not be repeated. */
export function intelDiff(before: string, after: string) {
  const oldLines = before === '' ? [] : before.split('\n')
  const newLines = after === '' ? [] : after.split('\n')
  let start = 0
  while (start < Math.min(oldLines.length, newLines.length) && oldLines[start] === newLines[start]) start++
  let end = 0
  while (end < Math.min(oldLines.length, newLines.length) - start &&
    oldLines[oldLines.length - end - 1] === newLines[newLines.length - end - 1]) end++
  return { start: start + 1, removed: oldLines.slice(start, oldLines.length - end),
    added: newLines.slice(start, newLines.length - end) }
}

export function intelFilePath(root: string, entry: string) {
  // Paths are case-sensitive ASCII; the body is UTF-8. Match the server's
  // segment grammar without trimming or rewriting the address.
  const segments = entry.split('/')
  if (entry.length > 512 || segments.length > 16 || segments[0] === INTEL_GUIDE ||
      segments.some((name) => !/^[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(name))) return undefined
  return root + entry
}
