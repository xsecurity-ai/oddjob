import { useState } from 'react'
import {
  Button, Dialog, DialogActions, DialogContent, DialogTitle, MenuItem, Stack, TextField,
  Typography,
} from '@mui/material'
import { retentionLabel } from '../lib/trash'
import { neon } from '../theme'

const USUAL = [0, 7, 30, 90]
const CUSTOM = 'custom'
const FOLLOW = 'site'

/** How long deleted things are kept: the usual choices, or a number of days.
 *  `follow` is the site's value, where following it is a choice. */
export function RetentionField({ value, onChange, label, max = 365, follow, disabled }: {
  value: number | null
  onChange: (days: number | null) => void
  label: string
  max?: number
  follow?: number
  disabled?: boolean
}) {
  const [custom, setCustom] = useState(value !== null && !USUAL.includes(value))
  const shown = value === null ? FOLLOW : custom ? CUSTOM : String(value)
  return (
    <Stack direction="row" spacing={1.5} useFlexGap sx={{ flexWrap: 'wrap' }}>
      <TextField select size="small" label={label} value={shown} disabled={disabled}
        sx={{ minWidth: 240 }}
        onChange={(e) => {
          const v = e.target.value
          setCustom(v === CUSTOM)
          if (v === FOLLOW) onChange(null)
          else if (v === CUSTOM) onChange(value || 30)
          else onChange(Number(v))
        }}>
        {follow !== undefined && (
          <MenuItem value={FOLLOW} sx={{ fontSize: 13 }}>
            Follow the site ({retentionLabel(follow).toLowerCase()})
          </MenuItem>
        )}
        {USUAL.map((n) => (
          <MenuItem key={n} value={String(n)} sx={{ fontSize: 13 }}>
            {n ? retentionLabel(n) : 'No retention: delete permanently'}
          </MenuItem>
        ))}
        <MenuItem value={CUSTOM} sx={{ fontSize: 13 }}>Custom…</MenuItem>
      </TextField>
      {custom && value !== null && (
        <TextField size="small" type="number" label="Days" value={value} disabled={disabled}
          sx={{ width: 110 }} slotProps={{ htmlInput: { min: 1, max } }}
          onChange={(e) => {
            const n = Math.round(Number(e.target.value))
            if (Number.isFinite(n)) onChange(Math.min(max, Math.max(1, n)))
          }} />
      )}
    </Stack>
  )
}

/** Asked before anything that purges the trash sooner. `warning` is the server's. */
export function PurgeWarning({ title, warning, action, onCancel, onConfirm, busy }: {
  title: string
  warning: string
  action: string
  onCancel: () => void
  onConfirm: () => void
  busy?: boolean
}) {
  return (
    <Dialog open onClose={onCancel} maxWidth="xs" fullWidth>
      <DialogTitle sx={{ fontSize: 15, color: neon.red }}>{title}</DialogTitle>
      <DialogContent>
        <Typography sx={{ fontSize: 13 }}>{warning}</Typography>
      </DialogContent>
      <DialogActions>
        <Button size="small" onClick={onCancel} sx={{ color: neon.muted }}>Cancel</Button>
        <Button size="small" onClick={onConfirm} disabled={busy} sx={{ color: neon.red }}>
          {action}
        </Button>
      </DialogActions>
    </Dialog>
  )
}
