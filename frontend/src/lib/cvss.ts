/** The CVSS 3.1 base metrics, for the picker. No scoring here: the server
 *  works out every score (backend/app/cvss.py). */
const CIA: [string, string][] = [['N', 'None'], ['L', 'Low'], ['H', 'High']]

export const CVSS_METRICS: { key: string; label: string; values: [string, string][] }[] = [
  { key: 'AV', label: 'Attack vector',
    values: [['N', 'Network'], ['A', 'Adjacent'], ['L', 'Local'], ['P', 'Physical']] },
  { key: 'AC', label: 'Attack complexity', values: [['L', 'Low'], ['H', 'High']] },
  { key: 'PR', label: 'Privileges required',
    values: [['N', 'None'], ['L', 'Low'], ['H', 'High']] },
  { key: 'UI', label: 'User interaction', values: [['N', 'None'], ['R', 'Required']] },
  { key: 'S', label: 'Scope', values: [['U', 'Unchanged'], ['C', 'Changed']] },
  { key: 'C', label: 'Confidentiality', values: CIA },
  { key: 'I', label: 'Integrity', values: CIA },
  { key: 'A', label: 'Availability', values: CIA },
]

export function cvssParts(vector: string | null | undefined): Record<string, string> {
  return Object.fromEntries((vector ?? '').split('/').slice(1)
    .map((p) => p.split(':') as [string, string]))
}

/** The vector for a full set of picks, or null while one is missing. */
export function cvssVector(picks: Record<string, string>): string | null {
  if (CVSS_METRICS.some((m) => !picks[m.key])) return null
  return ['CVSS:3.1', ...CVSS_METRICS.map((m) => `${m.key}:${picks[m.key]}`)].join('/')
}
