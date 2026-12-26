import { useState } from 'react'
import {
  Alert, Box, Button, Checkbox, Dialog, DialogActions, DialogContent, DialogTitle,
  FormControlLabel, Stack, TextField, alpha,
} from '@mui/material'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { neon } from '../theme'

/** Move targets, or names typed in, to Collateral Damage. Nothing recorded on
 *  them changes; they leave the target list until somebody moves them back.
 *  Names the server refused stay in the dialog, each with its reason. */
export function MoveToCollateral({ project, hosts, onClose }: {
  project: string
  /** The selected targets, or null to type names. */
  hosts: string[] | null
  onClose: () => void
}) {
  const qc = useQueryClient()
  const { isAdmin } = useAuth()
  const [typed, setTyped] = useState('')
  const [reason, setReason] = useState('')
  const [bar, setBar] = useState(false)
  const names = hosts ?? typed.split(/[\s,]+/).filter(Boolean)
  const move = useMutation({
    mutationFn: () => api.moveToCollateral(project, {
      hosts: names, reason: reason.trim() || undefined, bar }),
    onSuccess: (r) => {
      for (const k of ['collateral', 'targets', 'scope-violations'])
        void qc.invalidateQueries({ queryKey: [k] })
      if (Object.keys(r.refused).length === 0) onClose()
    },
  })
  const refused = Object.entries(move.data?.refused ?? {})
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ fontSize: 14, color: neon.orange }}>
        Move to Collateral Damage
      </DialogTitle>
      <DialogContent>
        <Stack spacing={1.5} sx={{ pt: 0.5 }}>
          <Box sx={{ fontSize: 12.5, color: alpha(neon.text, 0.85) }}>
            For what is out of scope. Findings, log book and history stay, and you can
            move it back at any time.
          </Box>
          {hosts
            ? <Box sx={{ fontSize: 12, fontFamily: 'ui-monospace, Menlo, monospace',
                         maxHeight: 140, overflow: 'auto', whiteSpace: 'pre-line' }}>
                {hosts.join('\n')}
              </Box>
            : <TextField size="small" label="Host names or addresses" value={typed}
                multiline minRows={2} autoFocus
                onChange={(e) => setTyped(e.target.value)} />}
          <TextField size="small" label="Reason" value={reason}
            onChange={(e) => setReason(e.target.value)} />
          {isAdmin(project) && (
            <FormControlLabel
              control={<Checkbox size="small" checked={bar}
                onChange={(e) => setBar(e.target.checked)} />}
              label={<Box sx={{ fontSize: 12 }}>
                Put any that are in scope on the out-of-scope list
              </Box>} />
          )}
          {move.error && <Alert severity="error">{(move.error as Error).message}</Alert>}
          {refused.length > 0 && (
            <Alert severity="warning">
              {(move.data?.moved.length ?? 0) > 0 && <Box>Moved {move.data?.moved.length}.</Box>}
              {refused.map(([name, why]) => <Box key={name}>{name}: {why}</Box>)}
            </Alert>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button size="small" onClick={onClose}>Close</Button>
        <Button size="small" variant="contained"
          disabled={names.length === 0 || names.length > 200 || move.isPending}
          onClick={() => move.mutate()}>
          Move {names.length > 1 ? names.length : ''}
        </Button>
      </DialogActions>
    </Dialog>
  )
}
