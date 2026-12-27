import { useState } from 'react'
import { Alert, Button, Link, Paper, Typography, alpha } from '@mui/material'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { push } from '../lib/route'
import { useRetention } from '../lib/trash'
import { PurgeWarning, RetentionField } from './RetentionField'
import { glow, neon } from '../theme'

/** How long this project keeps what is deleted. */
export function TrashRetentionCard({ project }: { project: string }) {
  const { isAdmin } = useAuth()
  const admin = isAdmin(project)
  const qc = useQueryClient()
  const { data, error } = useRetention(project)
  const [edited, setEdited] = useState<{ days: number | null } | null>(null)
  const [warning, setWarning] = useState<string | null>(null)
  const days = edited ? edited.days : data?.project_days ?? null

  const save = useMutation({
    mutationFn: async (confirm: boolean) => {
      if (!confirm) {
        const im = await api.trashImpact(project, days)
        if (im.lowers) { setWarning(im.warning); return }
      }
      await api.setTrashRetention(project, days, confirm)
      setWarning(null); setEdited(null)
      await qc.invalidateQueries({ queryKey: ['trash'] })
    },
    onError: () => setWarning(null),
  })
  const failed = (error ?? save.error) as Error | null

  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 2.5, borderColor: alpha(neon.cyan, 0.35) }}>
      <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 12,
                        letterSpacing: '0.14em', textTransform: 'uppercase', color: neon.cyan,
                        textShadow: glow(neon.cyan, 0.5), mb: 1 }}>
        Trash
      </Typography>
      <Typography variant="body2" sx={{ color: neon.muted, mb: 1.5 }}>
        A deleted target, finding or report stays in the{' '}
        <Link component="button" onClick={() => push({ view: 'trash', project })}>trash</Link>{' '}
        this long and can be restored with everything it had, then it is removed for good.
        Items keep the secrets and captured traffic they held. With no retention, a delete
        is permanent at once. A lower value applies at the next hourly purge.
      </Typography>
      {failed && <Alert severity="error" variant="outlined" sx={{ mb: 1.5 }}>{failed.message}</Alert>}
      {data && (
        <RetentionField key={String(data.project_days)} label="Keep deleted items for"
          value={days} follow={data.site_days} max={data.max_days} disabled={!admin || save.isPending}
          onChange={(d) => setEdited({ days: d })} />
      )}
      {admin ? (
        <Button size="small" variant="outlined" sx={{ mt: 1.5, display: 'block' }}
          disabled={!edited || save.isPending} onClick={() => save.mutate(false)}>Save</Button>
      ) : (
        <Typography sx={{ fontSize: 11, color: neon.muted, mt: 1 }}>
          Only a project admin can change this.
        </Typography>
      )}
      {warning && (
        <PurgeWarning title="Keep deleted items for less time?" warning={warning}
          action="Apply" busy={save.isPending}
          onCancel={() => setWarning(null)} onConfirm={() => save.mutate(true)} />
      )}
    </Paper>
  )
}
