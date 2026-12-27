import { useMemo, useState } from 'react'
import {
  Alert, Autocomplete, Box, Button, Chip, Link, MenuItem, Select, Stack,
  TextField, Tooltip, Typography, alpha,
} from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { api, type IdentityDiff, type IdentityDiffItem } from '../lib/api'
import { PacketModal } from './PacketModal'
import { neon, themed } from '../theme'

/**
 * Identity-diff authz analyzer (feat-05, first slice).
 *
 * Line up the exchanges stored for one host under two identities and ask
 * the one question an IDOR/BOLA test asks: did the server vary on who
 * asked? Three answers, and the first is the one that matters.
 *
 *   same       — identical response under both identities. The server
 *                returned the same object regardless of the caller, which
 *                is the signature of a broken object-level authorization.
 *                Read this bucket first.
 *   different  — each identity saw its own data. Usually healthy.
 *   gated      — one identity served, the other turned away (401/403 or a
 *                redirect). The boundary held for that pair.
 *
 * An "identity" is a capture-source label on the rows (`replay:<who>`,
 * `proxy`, a tool name, or the capture extension's per-identity tag). The
 * panel owns its own fetching, like the Assets and Takeovers panels, so
 * it can live behind a tab without the URL table underneath it.
 */

const BUCKETS: Record<IdentityDiffItem['bucket'],
  { label: string; color: string; why: string }> = themed(() => ({
  same: {
    label: 'Same response', color: neon.red,
    why: 'Both identities got the same response. The server ignored who '
       + 'asked — a possible broken object-level authorization (BOLA/IDOR). '
       + 'Start here.',
  },
  gated: {
    label: 'Gated', color: neon.green,
    why: 'One identity was served and the other was turned away (401/403 or '
       + 'a redirect to login). The boundary held for this pair.',
  },
  different: {
    label: 'Different', color: neon.muted,
    why: 'The responses differ between identities — each sees its own data. '
       + 'Usually the healthy case.',
  },
}))

function statusChip(code: number | null) {
  const c = code === null ? neon.muted
    : code >= 500 ? neon.red
    : code >= 400 ? (code === 401 || code === 403 ? neon.orange : neon.muted)
    : code >= 300 ? neon.yellow : neon.green
  return (
    <Box component="span" sx={{ color: c, fontFamily: 'monospace', fontWeight: 700 }}>
      {code ?? '—'}
    </Box>
  )
}

function Bucket({ which, items, a, b, onOpen }: {
  which: IdentityDiffItem['bucket']
  items: IdentityDiffItem[]
  a: string; b: string
  onOpen: (id: number) => void
}) {
  const meta = BUCKETS[which]
  return (
    <Box sx={{ mb: 2 }}>
      <Stack direction="row" spacing={1} sx={{ mb: 0.5, alignItems: 'center' }}>
        <Tooltip title={meta.why} arrow>
          <Chip size="small" label={`${meta.label} · ${items.length}`}
            sx={{ bgcolor: alpha(meta.color, 0.18), color: meta.color,
                  fontWeight: 700, border: `1px solid ${alpha(meta.color, 0.5)}` }} />
        </Tooltip>
      </Stack>
      {items.length === 0
        ? <Typography variant="caption" sx={{ color: neon.muted, pl: 0.5 }}>
            none
          </Typography>
        : (
          <Box sx={{ border: `1px solid ${alpha(meta.color, 0.25)}`, borderRadius: 1 }}>
            {items.map((it, i) => (
              <Box key={`${it.method}|${it.url}`}
                sx={{ display: 'flex', alignItems: 'center', gap: 1, px: 1, py: 0.5,
                      fontSize: 13,
                      borderTop: i ? `1px solid ${alpha(neon.muted, 0.15)}` : 'none' }}>
                <Box component="span" sx={{ color: neon.cyan, fontFamily: 'monospace',
                       fontWeight: 700, minWidth: 48 }}>
                  {it.method || 'GET'}
                </Box>
                <Tooltip title={it.url} arrow>
                  <Box component="span" sx={{ flex: 1, overflow: 'hidden',
                         textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                         fontFamily: 'monospace' }}>
                    {it.path}
                  </Box>
                </Tooltip>
                <Tooltip title={`${a}: evidence`} arrow>
                  <Link component="button" underline="hover" onClick={() => onOpen(it.web_id_a)}
                    sx={{ color: neon.purple }}>
                    {statusChip(it.status_a)}
                  </Link>
                </Tooltip>
                <Box component="span" sx={{ color: neon.muted }}>vs</Box>
                <Tooltip title={`${b}: evidence`} arrow>
                  <Link component="button" underline="hover" onClick={() => onOpen(it.web_id_b)}
                    sx={{ color: neon.purple }}>
                    {statusChip(it.status_b)}
                  </Link>
                </Tooltip>
              </Box>
            ))}
          </Box>
        )}
    </Box>
  )
}

export function IdentityDiffPanel({ project }: { project: string | null }) {
  const [host, setHost] = useState<string | null>(null)
  const [idA, setIdA] = useState('')
  const [idB, setIdB] = useState('')
  const [packet, setPacket] = useState<number | null>(null)
  // A diff is explicit: the operator picks a host and two identities and
  // asks. Nothing runs on selection alone, because a response body per
  // endpoint is not something to fetch speculatively.
  const [ran, setRan] = useState<{ host: string; a: string; b: string } | null>(null)

  const hosts = useQuery({
    queryKey: ['targetHosts', project],
    queryFn: () => api.targetHosts(project!),
    enabled: !!project,
  })

  const labels = useQuery({
    queryKey: ['identityLabels', project, host],
    queryFn: () => api.identityLabels(project!, host!),
    enabled: !!project && !!host,
  })

  const diff = useQuery<IdentityDiff>({
    queryKey: ['identityDiff', project, ran?.host, ran?.a, ran?.b],
    queryFn: () => api.identityDiff(project!, ran!.host, ran!.a, ran!.b),
    enabled: !!project && !!ran,
  })

  const options = useMemo(
    () => (labels.data?.identities ?? []), [labels.data])
  const canRun = !!host && !!idA && !!idB && idA !== idB

  if (!project) {
    return (
      <Box sx={{ p: 3 }}>
        <Typography sx={{ color: neon.muted }}>
          Pick a project to compare identities within.
        </Typography>
      </Box>
    )
  }

  return (
    <Box sx={{ height: '100%', overflow: 'auto', p: 2 }}>
      <Typography variant="body2" sx={{ color: neon.muted, mb: 1.5, maxWidth: 760 }}>
        Compare the exchanges captured on one host under two identities. The{' '}
        <b style={{ color: neon.red }}>Same response</b> bucket is the one to read
        first: it is where the server handed the same object to both callers —
        the signature of a broken object-level authorization. Responses are
        decoded and their volatile tokens (CSRF, timestamps, session ids) masked
        before they are compared, so a trivial difference does not hide a real
        match.
      </Typography>

      <Stack direction={{ xs: 'column', md: 'row' }} spacing={1.5}
        sx={{ mb: 2, alignItems: { md: 'center' } }}>
        <Autocomplete
          size="small" sx={{ minWidth: 260 }}
          options={hosts.data?.hosts ?? []}
          value={host}
          onChange={(_, v) => { setHost(v); setIdA(''); setIdB(''); setRan(null) }}
          renderInput={(p) => <TextField {...p} label="Host" placeholder="target host" />}
        />
        <Select size="small" displayEmpty value={idA}
          onChange={(e) => setIdA(e.target.value)}
          disabled={!host || options.length === 0} sx={{ minWidth: 200 }}>
          <MenuItem value="" disabled><em>identity A</em></MenuItem>
          {options.map((o) => (
            <MenuItem key={o.label} value={o.label}>
              {o.label} <Box component="span" sx={{ color: neon.muted, ml: 0.5 }}>
                ({o.exchanges})</Box>
            </MenuItem>
          ))}
        </Select>
        <Select size="small" displayEmpty value={idB}
          onChange={(e) => setIdB(e.target.value)}
          disabled={!host || options.length === 0} sx={{ minWidth: 200 }}>
          <MenuItem value="" disabled><em>identity B</em></MenuItem>
          {options.map((o) => (
            <MenuItem key={o.label} value={o.label}>
              {o.label} <Box component="span" sx={{ color: neon.muted, ml: 0.5 }}>
                ({o.exchanges})</Box>
            </MenuItem>
          ))}
        </Select>
        <Button variant="contained" size="small" disabled={!canRun}
          onClick={() => setRan({ host: host!, a: idA, b: idB })}>
          Run diff
        </Button>
      </Stack>

      {host && labels.isSuccess && options.length === 0 && (
        <Alert severity="info" sx={{ mb: 2 }}>
          No capture labels on {host} yet. Capture traffic under two identities
          (replay, proxy, or an import) and they will appear here.
        </Alert>
      )}
      {idA && idB && idA === idB && (
        <Alert severity="warning" sx={{ mb: 2 }}>Pick two different identities.</Alert>
      )}

      {diff.isError && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {(diff.error as Error)?.message ?? 'Could not run the diff.'}
        </Alert>
      )}

      {diff.data && (
        <Box>
          <Typography variant="caption" sx={{ color: neon.muted, display: 'block', mb: 1 }}>
            {diff.data.compared} endpoint(s) compared ·{' '}
            {diff.data.only_a} only {diff.data.identity_a} ·{' '}
            {diff.data.only_b} only {diff.data.identity_b}
          </Typography>
          <Bucket which="same" items={diff.data.same}
            a={diff.data.identity_a} b={diff.data.identity_b} onOpen={setPacket} />
          <Bucket which="gated" items={diff.data.gated}
            a={diff.data.identity_a} b={diff.data.identity_b} onOpen={setPacket} />
          <Bucket which="different" items={diff.data.different}
            a={diff.data.identity_a} b={diff.data.identity_b} onOpen={setPacket} />
        </Box>
      )}

      {packet !== null && (
        <PacketModal id={packet} onClose={() => setPacket(null)} />
      )}
    </Box>
  )
}
