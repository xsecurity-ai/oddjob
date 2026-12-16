/**
 * The verification vocabulary: status and proof-of-exploitation level.
 *
 * Here rather than in a view because more than one place renders it —
 * the findings table, the bulk bar and the finding modal — and copies
 * of a vocabulary are how they stop agreeing. Mirrors
 * `app/models.py` (VERIFICATION_STATES, POE_LEVELS) and
 * `app/verification.py` (the labels).
 */
export type VerificationStatus = 'unverified' | 'verified' | 'cannot_confirm'

export const VERIFICATION: Array<{
  value: VerificationStatus; label: string; color: string
}> = [
  { value: 'unverified', label: 'Unverified', color: '#7a8699' },
  { value: 'verified', label: 'Verified', color: '#4ade80' },
  { value: 'cannot_confirm', label: 'Cannot confirm', color: '#f5c518' },
]

export const VERIFICATION_LABEL: Record<string, string> =
  Object.fromEntries(VERIFICATION.map((v) => [v.value, v.label]))

export const VERIFICATION_COLOR: Record<string, string> =
  Object.fromEntries(VERIFICATION.map((v) => [v.value, v.color]))

export type PoeLevel = 'none' | 'theoretical' | 'observed' | 'reproduced'

/** Ordered weakest-first, which is also how the select reads. */
export const POE: Array<{ value: PoeLevel; label: string }> = [
  { value: 'none', label: 'None' },
  { value: 'theoretical', label: 'Theoretical' },
  { value: 'observed', label: 'Observed' },
  { value: 'reproduced', label: 'Reproduced' },
]

export const POE_LABEL: Record<string, string> =
  Object.fromEntries(POE.map((p) => [p.value, p.label]))
