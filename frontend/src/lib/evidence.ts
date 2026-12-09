/**
 * Pure helpers for surfacing tool evidence (httpx / crawl) in the UI.
 *
 * Everything here is defensive: the inputs are free text or
 * scanner-shaped JSON, and a helper that throws would blank a table row
 * or a modal over a cosmetic detail.
 */
import type { HttpxFingerprint, TlsInfo } from './api'

/** 1536 -> "1.5 KB". null / NaN / negative -> "". */
export function humanBytes(n: number | null | undefined): string {
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return ''
  if (n < 1024) return `${n} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
  return `${v >= 10 ? Math.round(v) : Math.round(v * 10) / 10} ${units[i]}`
}

export interface PageBadges {
  /** From "page type: <x>". */
  pageType: string | null
  /** The first "form: ..." line's kind, e.g. "login", if it had one. */
  formKinds: string[]
  /** At least one "form: " line. */
  form: boolean
  /** "an OpenAPI/Swagger document". */
  spec: boolean
  /** "API call: <x>". */
  api: boolean
  /** "endpoint read from JavaScript". */
  js: boolean
}

/** Parse the sentences `crawl._page_notes` joins with "; ". Never throws. */
export function parsePageNotes(notes: unknown): PageBadges {
  const out: PageBadges = {
    pageType: null, formKinds: [], form: false, spec: false, api: false, js: false,
  }
  if (typeof notes !== 'string' || !notes) return out
  for (const raw of notes.split('; ')) {
    const bit = raw.trim()
    let m: RegExpMatchArray | null
    if ((m = bit.match(/^page type:\s*(.+)$/))) {
      out.pageType = m[1].trim() || null
    } else if (bit.startsWith('form:')) {
      out.form = true
      // "form: POST /session (user, pass) [login]" -> kind is the
      // trailing bracket.
      const k = bit.match(/\[([^\]]+)\]\s*$/)
      if (k && !out.formKinds.includes(k[1])) out.formKinds.push(k[1])
    } else if (bit.includes('OpenAPI/Swagger')) {
      out.spec = true
    } else if (bit.startsWith('API call:')) {
      out.api = true
    } else if (bit.startsWith('endpoint read from JavaScript')) {
      out.js = true
    }
  }
  return out
}

/** Days from `now` until the cert's not_after; negative once past. null if unparseable. */
export function daysUntil(notAfter: unknown, now: number = Date.now()): number | null {
  if (typeof notAfter !== 'string' || !notAfter) return null
  const t = Date.parse(notAfter)
  if (Number.isNaN(t)) return null
  return Math.floor((t - now) / 86_400_000)
}

/** "expires in 12 days" / "EXPIRED 3 days ago" / "". */
export function expiryNote(tls: TlsInfo | undefined, now: number = Date.now()): string {
  const d = daysUntil(tls?.not_after, now)
  if (d === null) return tls?.expired ? 'EXPIRED' : ''
  if (d < 0 || tls?.expired) {
    return d < 0 ? `EXPIRED ${-d} day${d === -1 ? '' : 's'} ago` : 'EXPIRED'
  }
  if (d === 0) return 'expires today'
  return `expires in ${d} day${d === 1 ? '' : 's'}`
}

/** Every resolved address from a[] and aaaa[], deduped, order kept. */
export function resolvedAddresses(h: HttpxFingerprint | undefined): string[] {
  const seen = new Set<string>()
  for (const v of [...(Array.isArray(h?.a) ? h!.a! : []),
                   ...(Array.isArray(h?.aaaa) ? h!.aaaa! : [])]) {
    if (typeof v === 'string' && v) seen.add(v)
  }
  return [...seen]
}

/** Alternate hostnames, deduped (case-insensitive) and without the primary. */
export function altHostnames(primary: string, names: string[] | null | undefined): string[] {
  const p = (primary || '').toLowerCase()
  const seen = new Set<string>([p])
  const out: string[] = []
  for (const n of Array.isArray(names) ? names : []) {
    if (typeof n !== 'string' || !n) continue
    const k = n.toLowerCase()
    if (seen.has(k)) continue
    seen.add(k)
    out.push(n)
  }
  return out
}

/** "AS13335 Example Net (US)". Empty when the ASN says nothing. */
export function asnLabel(asn: HttpxFingerprint['asn']): string {
  if (!asn || typeof asn !== 'object') return ''
  const num = asn.as_number ? String(asn.as_number) : ''
  const n = num ? (/^as/i.test(num) ? num.toUpperCase() : `AS${num}`) : ''
  return [n, asn.as_name, asn.as_country ? `(${asn.as_country})` : '']
    .filter(Boolean).join(' ')
}

/** A scalar-or-list field as one display string ("a, b"); "" when empty. */
export function listText(v: unknown): string {
  if (Array.isArray(v)) return v.filter((x) => typeof x === 'string' && x).join(', ')
  return typeof v === 'string' ? v : ''
}

/** One header's value from a raw HTTP response (head only is read).
 *  `/api/web/{id}/packet` does not ship `webserver` / `content_length`
 *  as fields, but the response it does ship carries them. null if absent. */
export function responseHeader(raw: string | null | undefined, name: string): string | null {
  if (typeof raw !== 'string' || !raw) return null
  const head = raw.split(/\r?\n\r?\n/, 1)[0]
  const want = name.toLowerCase()
  for (const line of head.split(/\r?\n/).slice(1)) {
    const i = line.indexOf(':')
    if (i > 0 && line.slice(0, i).trim().toLowerCase() === want) {
      return line.slice(i + 1).trim() || null
    }
  }
  return null
}

const strs = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && !!x) : []

export interface PacketFacts {
  webserver: string | null
  contentLength: string
  finalUrl: string | null
  chain: string[]
  http2: boolean
  websocket: boolean
  favicon: string | null
  cpe: string[]
  bodyFqdn: string[]
}

/** What the metadata strip shows, from the packet's raw response and `extra`. */
export function packetFacts(
  url: string | null | undefined,
  response: string | null | undefined,
  extra: Record<string, unknown> | null | undefined,
): PacketFacts {
  const x = (extra && typeof extra === 'object' ? extra : {}) as Record<string, unknown>
  const cl = Number(responseHeader(response, 'content-length'))
  const final = typeof x.final_url === 'string' && x.final_url && x.final_url !== url
    ? x.final_url : null
  const fav = x.favicon ?? x.favicon_md5
  return {
    webserver: responseHeader(response, 'server'),
    contentLength: responseHeader(response, 'content-length') !== null
      ? humanBytes(cl) : '',
    finalUrl: final,
    chain: Array.isArray(x.chain_status_codes)
      ? x.chain_status_codes.filter((c) => typeof c === 'number' || typeof c === 'string').map(String)
      : [],
    http2: x.http2 === true,
    websocket: x.websocket === true,
    favicon: typeof fav === 'string' || typeof fav === 'number' ? String(fav) : null,
    cpe: strs(x.cpe),
    bodyFqdn: strs(x.body_fqdn),
  }
}
