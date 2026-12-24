/** Turning a table into CSV, PDF or an email. */
import { req } from './api'

export interface ExportTable { title: string; columns: string[]; rows: string[][] }
export type ExportFormat = 'csv' | 'pdf'

/** The most rows the server renders or mails. */
export const MAX_SERVER_ROWS = { csv: 50_000, pdf: 5_000 } as const

const PAGE = 500

/** Every row behind a paged listing, not the page on screen. */
export async function allPages<T>(
  fetchPage: (limit: number, offset: number) => Promise<{ items: T[]; total?: number | null }>,
  size = PAGE,
): Promise<T[]> {
  const out: T[] = []
  // A row arriving between two requests pushes one already read onto the next
  // page, so rows with an id are told apart by it. Rows without one are all
  // kept: two that read the same can still be two events.
  const seen = new Set<unknown>()
  let offset = 0
  for (;;) {
    const { items, total } = await fetchPage(size, offset)
    offset += items.length
    for (const item of items) {
      const row = item as { id?: unknown; vuln_id?: unknown; key?: unknown }
      const id = row.id ?? row.vuln_id ?? row.key
      if (id == null || !seen.has(id)) { seen.add(id); out.push(item) }
    }
    // A short page ends it too: a total can move while the pages are read.
    if (!items.length || (total != null ? offset >= total : items.length < size)) return out
  }
}

export function csvText(t: ExportTable): string {
  const cell = (s: string) =>
    `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`
  return [t.columns, ...t.rows].map(r => r.map(cell).join(',')).join('\r\n')
}

export function saveFile(name: string, blob: Blob) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export async function pdfBlob(t: ExportTable): Promise<Blob> {
  const res = await fetch('/api/exports/pdf', {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(t),
  })
  if (!res.ok) {
    const body = await res.json().catch(() => null) as { detail?: unknown } | null
    throw new Error(typeof body?.detail === 'string' ? body.detail : `${res.status} ${res.statusText}`)
  }
  return res.blob()
}

export const exportApi = {
  recipients: (project: string | null, siteWide?: boolean) =>
    req<{ items: { email: string; name: string }[] }>(`/api/exports/recipients?${new URLSearchParams(
      siteWide ? { site_wide: 'true' } : project ? { project } : {})}`),
  email: (body: ExportTable & { format: ExportFormat; to: string; project: string | null; site_wide: boolean
                               confirm_external: boolean }) =>
    req<{ sent: boolean; to: string }>('/api/exports/email', { method: 'POST', body: JSON.stringify(body) }),
}
