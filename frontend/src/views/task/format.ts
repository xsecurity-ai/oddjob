export const message = (e: unknown) => (e instanceof Error ? e.message : String(e))
export const when = (v: string | null) => (v ? new Date(v).toLocaleString() : '—')

/** Seconds from `start` to `end`, or to `now` while it has not ended. */
export function seconds(start: string, end: string | null, now: number): number {
  return Math.max(0, Math.round(((end ? Date.parse(end) : now) - Date.parse(start)) / 1000))
}

export function duration(s: number): string {
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m ${s % 60}s`
  const h = Math.floor(m / 60)
  return h < 48 ? `${h}h ${m % 60}m` : `${Math.floor(h / 24)}d ${h % 24}h`
}

const COMPACT = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 })
export const compact = (n: number) => COMPACT.format(n)
