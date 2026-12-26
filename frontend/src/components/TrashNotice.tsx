import { useEffect, useState } from 'react'
import { Alert, Button, Snackbar, alpha } from '@mui/material'
import { useQueryClient } from '@tanstack/react-query'
import { onTrashed, restoreAll, type Trashed } from '../lib/trash'
import { neon } from '../theme'

/** The notice right after a delete, with the way back. Mounted once, by App. */
export function TrashNotice() {
  const qc = useQueryClient()
  const [note, setNote] = useState<Trashed | null>(null)
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [bad, setBad] = useState(false)

  useEffect(() => onTrashed((t) => { setNote(t); setBad(false); setOpen(true) }), [])

  const undo = async () => {
    if (!note?.project) return
    setBusy(true)
    try {
      const r = await restoreAll(note.project, note.ids)
      setBad(r.failed.length > 0)
      setNote({ project: null, ids: [], text: r.failed.length
        ? `${r.restored} restored, ${r.failed.length} not: ${r.failed[0].error}`
        : r.working ? 'Restoring. A big target takes a minute.' : 'Restored.' })
      await qc.invalidateQueries()
    } catch (e) {
      setBad(true)
      setNote({ project: null, ids: [], text: e instanceof Error ? e.message : String(e) })
    } finally { setBusy(false) }
  }

  return (
    <Snackbar open={open} autoHideDuration={busy ? null : 12000}
      onClose={(_, why) => { if (why !== 'clickaway') setOpen(false) }}>
      <Alert severity={bad ? 'warning' : 'info'} variant="outlined" onClose={() => setOpen(false)}
        sx={{ bgcolor: alpha(neon.paper, 0.98), fontSize: 12.5, alignItems: 'center' }}
        action={note?.project && note.ids.length ? (
          <Button size="small" disabled={busy} onClick={() => void undo()} sx={{ color: neon.cyan }}>
            {busy ? 'Restoring…' : 'Undo'}
          </Button>
        ) : undefined}>
        {note?.text}
      </Alert>
    </Snackbar>
  )
}
