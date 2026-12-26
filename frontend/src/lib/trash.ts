/** The trash, in words: what a delete is about to do, and what one just did. */
import { useQuery } from '@tanstack/react-query'
import { api, type TrashRetention } from './api'

const days = (n: number) => `${n} day${n === 1 ? '' : 's'}`

/** What deleting does here, for a dialog. Undefined while it is not known. */
export function fate(r: TrashRetention | undefined, many = false): string {
  const it = many ? 'They' : 'It'
  if (!r) return 'Deleted items go to the project\'s trash, or for good if it keeps none.'
  if (!r.days) return 'This can\'t be undone: this project keeps no trash.'
  return `${it} ${many ? 'go' : 'goes'} to the trash for ${days(r.days)} and can be restored until then.`
}

/** A project's retention, read when a dialog opens and not served stale. */
export function useRetention(project: string | null | undefined, enabled = true) {
  return useQuery({
    queryKey: ['trash', 'retention', project],
    queryFn: () => api.trashRetention(project!),
    enabled: enabled && !!project, staleTime: 0,
  })
}

export function retentionLabel(n: number): string {
  return n ? days(n) : 'No retention'
}

/** One delete, for the notice that offers to undo it. */
export interface Trashed {
  text: string
  /** Null when the delete spanned projects: there is no one trash to undo from. */
  project: string | null
  ids: number[]
}

type Listener = (t: Trashed) => void
const listeners = new Set<Listener>()

export function onTrashed(fn: Listener): () => void {
  listeners.add(fn)
  return () => { listeners.delete(fn) }
}

/** Say what was deleted, once, wherever the person is by now. */
export function sayTrashed(what: string, project: string | null, ids: number[]) {
  const text = ids.length ? `${what} moved to the trash.` : `${what} deleted permanently.`
  for (const fn of listeners) fn({ text, project, ids })
}

/** The API takes 500 at a time. */
export async function restoreAll(project: string, ids: number[], merge = false) {
  const out = { restored: 0, working: 0, failed: [] as { id: number; error: string; merge_into?: string | null }[] }
  for (let at = 0; at < ids.length; at += 500) {
    const r = await api.trashRestore(project, ids.slice(at, at + 500), merge)
    out.restored += r.restored.length
    out.working += r.restored.filter((x) => x.state === 'restoring').length
    out.failed.push(...r.failed)
  }
  return out
}
