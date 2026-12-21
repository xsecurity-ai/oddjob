import { useMemo, useState } from 'react'
import {
  Alert, Box, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  MenuItem, Stack, TextField, Typography, alpha,
} from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type Target } from '../lib/api'
import { useAuth } from '../lib/auth'
import { neon } from '../theme'

/**
 * Share a target with another engagement, or take it out of this one.
 *
 * **One live target, not a copy.** Once shared, the host is in both
 * projects' lists and reports, and anything recorded against it from
 * either side — a finding, a note, a Ghost result — is the same row in
 * both. The dialog says that before it asks, because it is the whole
 * consequence.
 *
 * Offered only projects the caller is admin on: the server requires
 * admin on both sides and this avoids listing ones it would refuse.
 * Across clients — or where either project has no client recorded —
 * the server wants both codes typed, and so does this.
 */
export function ShareTargetDialog({ project, target, onClose }: {
  project: string; target: Target; onClose: () => void
}) {
  const qc = useQueryClient()
  const { roleOn } = useAuth()
  const [other, setOther] = useState('')
  const [typed, setTyped] = useState('')

  const projects = useQuery({ queryKey: ['projects'], queryFn: api.projects })
  const members = useMemo(
    () => new Set(target.shared_projects?.length
      ? target.shared_projects : [project]), [target, project])
  const here = projects.data?.items.find((p) => p.code === project)
  const choices = (projects.data?.items ?? []).filter(
    (p) => !members.has(p.code) && roleOn(p.code) === 'admin')
  const chosen = choices.find((p) => p.code === other)

  // A blank client is not a match: "nobody recorded who this is for"
  // is not evidence of the same customer. Mirrors `_same_client`.
  const sameClient = !!chosen && !!here
    && !!(here.client ?? '').trim()
    && (here.client ?? '').trim().toLowerCase()
       === (chosen.client ?? '').trim().toLowerCase()
  const want = `${project},${other}`
  const confirmed = sameClient
    || typed.replace(/\s+/g, '').toUpperCase() === want.toUpperCase()

  const refresh = () => {
    for (const k of ['targets', 'target-detail', 'projects', 'vulns', 'services', 'intel']) {
      void qc.invalidateQueries({ queryKey: [k] })
    }
  }

  const share = useMutation({
    mutationFn: () => api.shareTarget(project, target.host, other,
                                      sameClient ? '' : want),
    onSuccess: () => { refresh(); onClose() },
  })
  const leave = useMutation({
    mutationFn: () => api.unshareTarget(project, target.host),
    onSuccess: () => { refresh(); onClose() },
  })

  const shared = (target.shared_projects?.length ?? 0) > 1

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ color: neon.cyan }}>Share {target.host}</DialogTitle>
      <DialogContent>
        <Typography variant="body2" sx={{ color: neon.text, mb: 1.5 }}>
          Sharing makes this <b>one target</b> a member of another engagement
          as well — not a copy. Its services, findings, notes and Ghost
          results are the same in both, work from either side shows in the
          other, and it appears in both projects’ reports. Both projects can also see
          the target’s Intel tree, including its revision history.
        </Typography>

        {shared && (
          <Box sx={{ mb: 2 }}>
            <Typography variant="caption" sx={{ color: neon.muted }}>
              Already in
            </Typography>
            <Stack direction="row" spacing={0.6} sx={{ mt: 0.5, flexWrap: 'wrap' }}>
              {target.shared_projects!.map((c) => (
                <Chip key={c} size="small" label={c} sx={{
                  bgcolor: alpha(c === project ? neon.pink : neon.cyan, 0.14),
                  color: c === project ? neon.pink : neon.cyan }} />
              ))}
            </Stack>
          </Box>
        )}

        <TextField select fullWidth size="small" label="Share with"
          value={other} onChange={(e) => { setOther(e.target.value); setTyped('') }}
          helperText={projects.isLoading ? 'Loading engagements…'
            : choices.length ? 'Engagements you are admin on'
            : 'No other engagement you are admin on'}>
          {choices.map((p) => (
            <MenuItem key={p.code} value={p.code}>
              {p.code}{p.client ? ` — ${p.client}` : ''}
            </MenuItem>
          ))}
        </TextField>

        {chosen && !sameClient && (
          <>
            <Alert severity="warning" sx={{ mt: 1.5, fontSize: 12 }}>
              {project} ({here?.client || 'no client recorded'}) and{' '}
              {other} ({chosen.client || 'no client recorded'}) are not
              recorded as the same client. {target.host} and everything
              recorded against it will be in both engagements’ reports.
            </Alert>
            <TextField fullWidth size="small" sx={{ mt: 1.5 }} value={typed}
              label={`Type ${want} to confirm`}
              onChange={(e) => setTyped(e.target.value)} />
          </>
        )}

        {(share.error || leave.error) ? (
          <Alert severity="error" sx={{ mt: 1.5 }}>
            {String(share.error ?? leave.error)}
          </Alert>
        ) : null}
      </DialogContent>
      <DialogActions sx={{ justifyContent: 'space-between' }}>
        {/* Leaving is symmetric: whichever project this is, it goes and
            the others keep the host, findings and all. */}
        {shared ? (
          <Button onClick={() => leave.mutate()} disabled={leave.isPending}
            sx={{ color: neon.red }}>
            Remove from {project}
          </Button>
        ) : <span />}
        <Stack direction="row" spacing={1}>
          <Button onClick={onClose} sx={{ color: neon.muted }}>Cancel</Button>
          <Button disabled={!other || !confirmed || share.isPending}
            onClick={() => share.mutate()} sx={{ color: neon.cyan }}>
            {share.isPending ? 'Sharing…' : `Share with ${other || '…'}`}
          </Button>
        </Stack>
      </DialogActions>
    </Dialog>
  )
}
