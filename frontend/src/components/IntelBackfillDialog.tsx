import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Alert, Button, Checkbox, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, Stack, Typography } from '@mui/material'
import type { Target, Vuln } from '../lib/api'
import { intelApi } from '../lib/intel'
import { IntelText } from './IntelText'

export function IntelBackfillDialog({ target, findings, project, onClose }: {
  target: Pick<Target, 'id' | 'host' | 'notes'>; findings: Vuln[]; project: string; onClose: () => void
}) {
  const qc = useQueryClient()
  const [notes, setNotes] = useState(false)
  const [ids, setIds] = useState<number[]>([])
  const [applied, setApplied] = useState(false)
  const run = useMutation({
    mutationFn: (apply: boolean) => intelApi.backfill(target.id, project, { notes, finding_ids: ids, apply }),
    onSuccess: (_, apply) => {
      setApplied(apply)
      if (apply) {
        void qc.invalidateQueries({ queryKey: ['intel'] })
        void qc.invalidateQueries({ queryKey: ['target-detail', project, target.host] })
      }
    },
  })
  const pending = run.isPending
  return <Dialog open onClose={pending ? undefined : onClose} fullWidth maxWidth="md">
    <DialogTitle>Preview legacy Intel import</DialogTitle>
    <DialogContent dividers><Stack spacing={1}>
      <Alert severity="info">Select only legacy target notes or catch-all findings that belong in the shared Intel tree. The originals and finding fields are not changed. Review every proposed file for private information before applying.</Alert>
      {target.notes && <FormControlLabel label="Legacy target notes" control={<Checkbox checked={notes} disabled={pending || applied}
        onChange={(_, value) => { setNotes(value); run.reset() }} />} />}
      {findings.some((f) => f.description) && <Stack sx={{ maxHeight: 175, overflow: 'auto' }}>
        {findings.filter((f) => f.description).map((f) => <FormControlLabel key={f.id} label={`Finding #${f.id}: ${f.title}`}
          control={<Checkbox checked={ids.includes(f.id)} disabled={pending || applied} onChange={(_, value) => {
            setIds(value ? [...ids, f.id] : ids.filter((id) => id !== f.id)); run.reset()
          }} />} />)}
      </Stack>}
      {run.error && <Alert severity="error">{run.error.message}</Alert>}
      {run.data?.warnings?.map((warning, i) => <Alert key={i} severity="warning">{warning}</Alert>)}
      {run.data?.items.map((item, i) => <Stack key={i} spacing={0.5}>
        <Typography sx={{ overflowWrap: 'anywhere' }}>{item.source} → {item.path} · {item.status}</Typography>
        {item.preview != null && <IntelText text={item.preview} />}
      </Stack>)}
      {applied && <Alert severity="success">Import finished. {run.data?.changed.length ?? 0} file(s) changed.</Alert>}
    </Stack></DialogContent>
    <DialogActions>
      <Button disabled={pending} onClick={onClose}>{applied ? 'Done' : 'Cancel'}</Button>
      {!applied && <>
        <Button disabled={pending || (!notes && !ids.length)} onClick={() => run.mutate(false)}>Preview selected</Button>
        <Button variant="contained" disabled={pending || !run.data?.items.some((i) => i.preview != null)}
          onClick={() => run.mutate(true)}>Apply reviewed import</Button>
      </>}
    </DialogActions>
  </Dialog>
}
