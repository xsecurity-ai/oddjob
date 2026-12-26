import type { CloudRegionHeadroom } from './api'

/**
 * How the Deploy with AWS dialog presents one region. Pure, so the rules
 * the server enforces (a hard cap at the free Elastic IPs) are checked
 * here without a DOM.
 *
 * A region is selectable only with at least one free Elastic IP that was
 * actually counted: room that could not be confirmed is not room, and the
 * server refuses a provision it cannot confirm.
 */
export interface RegionChoice {
  region: string
  /** Free Elastic IPs, or null when unknown (error, not counted). */
  free: number | null
  available: boolean
  /** The short text beside the name in the list. */
  label: string
  /** Why it cannot be chosen, for the tooltip; null when it can. */
  reason: string | null
  /** The quota was not readable; the AWS default stands in. */
  assumed: boolean
}

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`

export function regionChoice(r: CloudRegionHeadroom,
                             noun = 'Elastic IP'): RegionChoice {
  const assumed = r.quota_source === 'assumed'
  if (r.error || r.free === null || r.free === undefined) {
    return {
      region: r.region, free: null, available: false, assumed,
      label: 'unavailable',
      reason: r.error || r.note || `${noun}s could not be counted`,
    }
  }
  const free = r.free
  return {
    region: r.region, free, available: free > 0, assumed,
    label: `${plural(free, `free ${noun}`)}${assumed ? ' (quota assumed)' : ''}`,
    reason: free > 0 ? null
      : `No free ${noun}s: ${r.in_use ?? '?'} of ${r.quota ?? '?'} in use`
        + (assumed ? ' (quota assumed: the default; it could not be read)' : '')
        + '. Release some or raise the quota.',
  }
}

/** Whether `count` ghosts can be asked for in a region with `free` IPs. */
export function countFits(count: number, free: number | null): boolean {
  return Number.isInteger(count) && count >= 1 && count <= 50
    && free !== null && count <= free
}

/** The count field's helper text. */
export function countHelper(region: string, choice: RegionChoice | undefined,
                            loading: boolean, noun = 'Elastic IP'): string {
  if (loading) return `Reading ${noun}s in ${region}…`
  if (!choice) return `${region} is not in the account's region list`
  if (choice.free === null) return `${noun}s in ${region} could not be counted`
  return `${plural(choice.free, noun)} available in ${region}`
    + (choice.assumed ? ' (quota assumed)' : '')
}
