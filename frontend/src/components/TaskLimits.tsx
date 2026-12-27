import { Stack, TextField } from '@mui/material'

export interface Limits { turns: string; minutes: string; tokens: string; passes: string }

/** What a new task may take unless somebody says otherwise. */
export const LIMITS: Limits = { turns: '500', minutes: '240', tokens: '', passes: '5' }

export const limitsBody = (v: Limits) => ({
  max_turns: Number(v.turns), max_minutes: Number(v.minutes), max_tokens: Number(v.tokens),
})

const within = (v: string, low: number, high: number) =>
  v.trim() !== '' && Number.isInteger(Number(v)) && Number(v) >= low && Number(v) <= high
export const limitsOk = (v: Limits) => within(v.turns, 1, 1000) && within(v.minutes, 1, 1440)
  && within(v.passes, 1, 10) && (v.tokens.trim() === '' || within(v.tokens, 0, 2_000_000_000))

export function TaskLimits({ value, onChange, passes }: {
  value: Limits
  onChange: (v: Limits) => void
  /** Ask how many times it goes over the target. */
  passes?: boolean
}) {
  const field = (key: keyof Limits, label: string, placeholder?: string) => (
    <TextField label={label} type="number" size="small" value={value[key]} placeholder={placeholder}
      onChange={(e) => onChange({ ...value, [key]: e.target.value })}
      sx={{ flex: '1 1 120px' }}
      slotProps={placeholder ? { inputLabel: { shrink: true } } : undefined} />
  )
  return (
    <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
      {passes && field('passes', 'Passes (1-10)')}
      {field('turns', 'Turns (1-1000)')}
      {field('minutes', 'Minutes (1-1440)')}
      {field('tokens', 'Tokens', 'No limit')}
    </Stack>
  )
}
