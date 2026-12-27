import { useState } from 'react'
import { Alert, Box, Button, Chip, Stack, Typography } from '@mui/material'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api, type FindingExchange } from '../lib/api'
import { neon } from '../theme'
import { PacketModal } from './PacketModal'

const ROLE = {
  proof: { label: 'Proof', title: 'Shows the finding' },
  control: { label: 'Control', title: 'The same without it, for comparison' },
  related: { label: 'Related', title: 'Helps to understand it' },
} as const

/** The captured exchanges that show a finding. */
export function FindingTraffic({ vuln, rows, canWrite }: {
  vuln: number; rows: FindingExchange[]; canWrite: boolean
}) {
  const qc = useQueryClient()
  const [open, setOpen] = useState<number | null>(null)
  const unlink = useMutation({
    mutationFn: (web: number) => api.unlinkTraffic(vuln, web),
    onSettled: () => qc.invalidateQueries({ queryKey: ['vuln', vuln] }),
  })
  return (
    <Box>
      <Typography component="h3" sx={{ fontFamily: `'Orbitron', sans-serif`, fontSize: 10.5,
        letterSpacing: '0.16em', color: neon.cyan, mb: 0.75 }}>TRAFFIC</Typography>
      {unlink.error && <Alert severity="error">{unlink.error.message}</Alert>}
      <Box component="ul" sx={{ m: 0, p: 0, listStyle: 'none' }}>
        {rows.map((e) => (
          <Stack component="li" key={e.web_id} direction="row" spacing={1} sx={{ alignItems: 'center', py: 0.3 }}>
            <Chip size="small" variant="outlined" label={ROLE[e.role].label} title={ROLE[e.role].title}
              sx={{ width: 74, flexShrink: 0 }} />
            <Typography noWrap title={e.url} sx={{ flex: 1, minWidth: 0, fontSize: 12.5,
              fontFamily: `'Share Tech Mono', monospace` }}>{e.method || 'GET'} {e.url}</Typography>
            <Typography sx={{ fontSize: 12, color: neon.muted, flexShrink: 0 }}>
              {e.status_code ?? 'no answer'}</Typography>
            <Button size="small" onClick={() => setOpen(e.web_id)} sx={{ flexShrink: 0 }}
              aria-label={`Open request and response ${e.web_id}`}>Open</Button>
            {canWrite && <Button size="small" color="error" disabled={unlink.isPending} sx={{ flexShrink: 0 }}
              aria-label={`Unlink ${e.web_id}`} onClick={() => unlink.mutate(e.web_id)}>Unlink</Button>}
          </Stack>
        ))}
      </Box>
      {open !== null && <PacketModal id={open} onClose={() => setOpen(null)} />}
    </Box>
  )
}
