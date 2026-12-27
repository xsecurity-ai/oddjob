/** Severity colors, shared.
 *
 * Was defined inside VulnsView, which meant anything else showing a
 * severity had to either import a view or invent its own palette.
 */
import { neon, themed } from '../theme'

export const SEVERITY_COLOR: Record<string, string> = themed(() => ({
  critical: neon.red, high: neon.orange, medium: neon.yellow,
  low: neon.cyan, info: neon.muted,
}))

/** The optimistic-store key for one finding's severity (#552). One per
 *  finding, shared by the All tab's cell and the finding window, so a
 *  change in either shows in both and the last one made wins. */
export const severityKey = (id: number) => `vuln:${id}:severity`
