/**
 * Whether a secret finding's credential was checked live (issue #444).
 *
 * Six words, and the difference between three of them is the point:
 * `not_run` (nobody asked a validator), `skipped` (asked; no permitted
 * validator exists for this kind) and `undetermined` (asked; the
 * provider gave no answer) all mean "we do not know", for three
 * different reasons, and none of them means "dead".
 *
 * Here rather than in a view because the vulns column, the secrets
 * list and the finding modal all render it.
 */
export const SECRET_VALIDATION: Array<{ value: string; label: string; color: string }> = [
  { value: 'valid', label: 'Live', color: '#ff4d6d' },
  { value: 'invalid', label: 'Not live', color: '#4ade80' },
  { value: 'pending', label: 'Validating…', color: '#38bdf8' },
  { value: 'undetermined', label: 'Undetermined', color: '#f5c518' },
  { value: 'skipped', label: 'No validator', color: '#a78bfa' },
  { value: 'not_run', label: 'Not validated', color: '#7a8699' },
]

export const SECRET_VALIDATION_LABEL: Record<string, string> =
  Object.fromEntries(SECRET_VALIDATION.map((s) => [s.value, s.label]))

export const SECRET_VALIDATION_COLOR: Record<string, string> =
  Object.fromEntries(SECRET_VALIDATION.map((s) => [s.value, s.color]))
