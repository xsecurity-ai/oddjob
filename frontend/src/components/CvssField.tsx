/** A finding's CVSS 3.1 base vector: read it, or pick its metrics and save.
 *
 *  The score shown is the server's, for a saved vector and for the one
 *  being picked, so there is one implementation of the formula.
 */
import { useState } from 'react'
import { Box, Button, MenuItem, Stack, TextField, Typography } from '@mui/material'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../lib/api'
import { CVSS_METRICS, cvssParts, cvssVector } from '../lib/cvss'
import { neon } from '../theme'

export function CvssField({ vulnId, vector, score, source, pending, canWrite }: {
  vulnId: number
  vector: string | null | undefined
  score: number | null | undefined
  source: string | null | undefined
  /** Why a true positive has none yet, as the server words it. */
  pending: string | null | undefined
  canWrite: boolean
}) {
  const qc = useQueryClient()
  // null while not editing.
  const [picks, setPicks] = useState<Record<string, string> | null>(null)
  const draft = picks ? cvssVector(picks) : null
  const preview = useQuery({
    queryKey: ['cvss-score', draft],
    queryFn: () => api.cvssScore(draft as string),
    enabled: draft != null,
  })
  const save = useMutation({
    mutationFn: (v: string) => api.saveCvss(vulnId, v),
    onSuccess: () => {
      setPicks(null)
      void qc.invalidateQueries({ queryKey: ['vuln', vulnId] })
      void qc.invalidateQueries({ queryKey: ['vulns'] })
    },
  })

  return (
    <Box>
      <Typography sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10.5,
                        letterSpacing: '0.16em', color: neon.cyan, mb: 0.75 }}>
        CVSS 3.1
      </Typography>
      <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center', flexWrap: 'wrap', rowGap: 1 }}>
        {vector ? (
          <>
            <Typography sx={{ fontSize: 18, fontWeight: 700, color: neon.text }}>
              {score?.toFixed(1)}
            </Typography>
            <Typography sx={{ fontFamily: `'Share Tech Mono', monospace`, fontSize: 12.5,
                              color: neon.text, wordBreak: 'break-all' }}>
              {vector}
            </Typography>
            {source === 'model' && (
              <Typography sx={{ fontSize: 11, color: neon.yellow }}>
                model-suggested, not yet saved by a person
              </Typography>
            )}
          </>
        ) : (
          <Typography sx={{ fontSize: 12, color: neon.muted }}>
            No vector{pending ? `: ${pending}` : ''}
          </Typography>
        )}
        {canWrite && !picks && (
          <>
            {vector && source === 'model' && (
              <Button size="small" variant="outlined" disabled={save.isPending}
                onClick={() => save.mutate(vector)}>
                Accept
              </Button>
            )}
            <Button size="small" variant="outlined" onClick={() => setPicks(cvssParts(vector))}>
              {vector ? 'Edit' : 'Set vector'}
            </Button>
          </>
        )}
      </Stack>
      {picks && (
        <Box sx={{ mt: 1.25 }}>
          <Box sx={{ display: 'grid', gap: 1.25,
                     gridTemplateColumns: 'repeat(auto-fill, minmax(170px, 1fr))' }}>
            {CVSS_METRICS.map((m) => (
              <TextField key={m.key} select size="small" label={m.label}
                value={picks[m.key] ?? ''}
                onChange={(e) => setPicks({ ...picks, [m.key]: e.target.value })}>
                {m.values.map(([v, label]) => (
                  <MenuItem key={v} value={v} sx={{ fontSize: 12.5 }}>{label}</MenuItem>
                ))}
              </TextField>
            ))}
          </Box>
          <Stack direction="row" spacing={1.5} sx={{ alignItems: 'center', mt: 1 }}>
            <Button size="small" variant="contained" disabled={!draft || save.isPending}
              onClick={() => draft && save.mutate(draft)}>
              Save
            </Button>
            <Button size="small" onClick={() => setPicks(null)}>Cancel</Button>
            <Typography sx={{ fontSize: 12.5, color: neon.text }}>
              {!draft ? 'Choose all eight metrics'
                : preview.data ? `Score ${preview.data.score.toFixed(1)}` : 'Scoring…'}
            </Typography>
          </Stack>
        </Box>
      )}
      {save.error && (
        <Typography sx={{ fontSize: 11.5, color: neon.red, mt: 0.5 }}>
          {(save.error as Error).message}
        </Typography>
      )}
    </Box>
  )
}
