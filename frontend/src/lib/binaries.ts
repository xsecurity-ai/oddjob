import { ApiError, req } from './api'

export interface Worker { configured: boolean; connected: boolean; busy: boolean }
export interface BinaryRow {
  id: number; project_code: string; name: string; size: number; sha256: string; sha1: string; md5: string
  status: 'new' | 'queued' | 'running' | 'done' | 'failed'; detail: string | null
  created_by: string | null; created_at: string; requested_by: string | null
  started_at: string | null; finished_at: string | null
}
export interface BinaryDetail extends BinaryRow { worker: Worker }
export interface Overview {
  format: string; arch: string; compiler: string; image_base: string; ghidra: string
  functions_found: number; functions_listed: number; decompiled: number; failed: number; not_reached: number
  sections: { name: string; address: string; size: number; permissions: string }[]
  imports: { library: string; name: string }[]; imports_total: number
  exports: { address: string; name: string }[]; exports_total: number
}
export interface Fn {
  address: string; name: string; size: number; kind: string; callers: number; callees: number; decompiled: boolean
}
export interface Call { address: string | null; name: string }
export interface FnCode extends Fn {
  code: string | null; note?: string; start?: number; total_lines?: number; next_start?: number | null
  called_by?: Call[]; calls?: Call[]
}
export interface Page<T> { items: T[]; matched: number }

export const BINARY_STATUS: Record<BinaryRow['status'], string> = {
  new: 'Not analyzed', queued: 'Waiting', running: 'Analyzing', done: 'Analyzed', failed: 'Failed',
}
export const working = (s?: string) => s === 'queued' || s === 'running'
export const PAGE = 200

/** Why Analyze is off, or null. */
export function whyNot(w: Worker): string | null {
  if (w.connected) return null
  return w.configured ? 'The Ghidra worker is set up but not connected. Check its container.'
    : 'Ghidra is not set up on this server. An administrator can turn it on: see docs/binaries.md.'
}

const at = (id: number, rest = '', q: Record<string, string | number> = {}) =>
  `/api/binaries/${id}${rest}?${new URLSearchParams(Object.entries(q).map(([k, v]) => [k, String(v)]))}`

export const binariesApi = {
  list: (project: string) => req<{ items: BinaryRow[]; worker: Worker }>(
    `/api/binaries?${new URLSearchParams({ project, limit: '500' })}`),
  get: (id: number) => req<BinaryDetail>(at(id)),
  upload: async (project: string, file: File) => {
    const res = await fetch(`/api/binaries?${new URLSearchParams({ project, name: file.name })}`, {
      method: 'POST', body: file, credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Content-Type': 'application/octet-stream' } })
    if (!res.ok) {
      const b = await res.json().catch(() => null)
      throw new ApiError(res.status, b?.detail ? String(b.detail) : `${res.status} ${res.statusText}`)
    }
    return res.json() as Promise<BinaryRow>
  },
  remove: (id: number) => req(at(id), { method: 'DELETE' }),
  analyze: (id: number, again: boolean) => req<BinaryDetail>(at(id, '/analyze', { again: String(again) }), { method: 'POST' }),
  download: (id: number) => at(id, '/download'),
  overview: (id: number) => req<Overview>(at(id, '/overview')),
  functions: (id: number, q: string, limit: number) => req<Page<Fn>>(at(id, '/functions', { q, limit })),
  code: (id: number, fn: string, start: number) => req<FnCode>(at(id, '/function', { function: fn, start, count: 2000 })),
  strings: (id: number, q: string, limit: number) => req<Page<{ address: string; text: string }>>(at(id, '/strings', { q, limit })),
}
