import { useMemo, useState } from 'react'
import {
  Alert, Box, Button, Chip, IconButton, MenuItem, Select, Stack, Table, TableBody,
  TableCell, TableHead, TableRow, TextField, Tooltip, Typography,
} from '@mui/material'
import CheckIcon from '@mui/icons-material/Check'
import CloseIcon from '@mui/icons-material/Close'
import DeleteIcon from '@mui/icons-material/DeleteOutlined'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, LEAD_KINDS, type Lead, type LeadKind, type LeadStatus } from '../lib/api'
import { useAuth } from '../lib/auth'
import { neon } from '../theme'

/* --------------------------------------------------------------------------
   Leads: what later stages learned that earlier ones can use.

   An accepted lead is new input to a standing order that has already
   run, and the next cycle re-runs it with ONLY what is new. Proposed
   ones (an agent's suggestions) do nothing until somebody accepts them.
   The server's app/leads.py has the whole design.
   -------------------------------------------------------------------------- */

const KIND_HELP: Record<LeadKind, string> = {
  path_word: 'A path to ask every web server for, e.g. api/v2 or fms-admin. '
    + 'Re-runs content discovery on each origin already swept, with only the '
    + 'new paths. Needs web discovery set to brute force. May name one host.',
  name_label: 'A subdomain label, e.g. staging or fmsapi. Tried under every '
    + 'zone already enumerated; names that resolve become targets, scope '
    + 'permitting. Needs zone enumeration on.',
  root: 'A zone to enumerate, e.g. newbrand.acme.example. Scope still decides.',
  term: 'A product name, codename or other term. Recorded for agents and '
    + 'searches; no standing order uses it yet.',
  tech: 'A technology the estate runs. Recorded; no standing order uses it yet.',
}

const STATUS_COLOUR: Record<LeadStatus, string> = {
  proposed: neon.yellow, accepted: neon.green, rejected: neon.muted,
}

export function LeadsView({ project }: { project: string | null }) {
  const { canWrite } = useAuth()
  const qc = useQueryClient()
  const writable = canWrite(project)
  const [kind, setKind] = useState<LeadKind>('path_word')
  const [text, setText] = useState('')
  const [host, setHost] = useState('')
  const [note, setNote] = useState('')
  const [filter, setFilter] = useState<LeadStatus | 'all'>('all')
  const [result, setResult] = useState<string | null>(null)

  const leads = useQuery({
    queryKey: ['leads', project],
    queryFn: () => api.leads(project!),
    enabled: !!project,
  })
  const refresh = () => qc.invalidateQueries({ queryKey: ['leads', project] })

  const add = useMutation({
    mutationFn: () => api.addLeads(project!, {
      kind, values: text.split(/\n|,/).map((v) => v.trim()).filter(Boolean),
      host: host.trim() || undefined, note: note.trim() || undefined,
    }),
    onSuccess: (r) => {
      const bad = Object.entries(r.refused)
      setResult([
        `${r.created.length} added`,
        r.existing.length ? `${r.existing.length} already on file` : '',
        bad.length ? `refused: ${bad.map(([v, why]) => `${v} (${why})`).join('; ')}` : '',
      ].filter(Boolean).join(' · '))
      if (r.created.length) setText('')
      void refresh()
    },
  })
  const decide = useMutation({
    mutationFn: ({ id, status }: { id: number; status: LeadStatus }) =>
      api.decideLead(project!, id, status),
    onSuccess: () => void refresh(),
  })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteLead(project!, id),
    onSuccess: () => void refresh(),
  })

  const rows = useMemo(() => (leads.data ?? []).filter(
    (l) => filter === 'all' || l.status === filter), [leads.data, filter])
  const count = (s: LeadStatus) => (leads.data ?? []).filter((l) => l.status === s).length

  if (!project) {
    return <Box sx={{ p: 3, color: neon.muted }}>Leads belong to one engagement. Pick a project.</Box>
  }

  return (
    <Stack spacing={2} sx={{ p: 2, maxWidth: 1200 }}>
      <Box>
        <Typography variant="h6" sx={{ color: neon.cyan }}>Leads</Typography>
        <Typography sx={{ fontSize: 12.5, color: neon.muted, maxWidth: 860 }}>
          Things learned along the way that earlier enumeration should be re-run
          with: paths from a blog post, a naming scheme, a new zone. When a lead
          is accepted, the standing orders re-run each subject they have already
          worked with only the new words, once. Agents propose leads; they wait
          here until someone accepts them, unless the project auto-accepts.
        </Typography>
      </Box>

      {writable && (
        <Stack spacing={1} sx={{ p: 1.5, border: `1px solid ${neon.muted}33`, borderRadius: 1 }}>
          <Stack direction="row" spacing={1} sx={{ alignItems: 'flex-start' }}>
            <Select size="small" value={kind} onChange={(e) => setKind(e.target.value as LeadKind)}
              sx={{ minWidth: 150, fontSize: 12.5 }}>
              {LEAD_KINDS.map((k) => <MenuItem key={k} value={k} sx={{ fontSize: 12.5 }}>{k}</MenuItem>)}
            </Select>
            <TextField size="small" multiline minRows={2} maxRows={8} fullWidth
              placeholder="one per line (or comma separated)"
              value={text} onChange={(e) => setText(e.target.value)} />
          </Stack>
          <Typography sx={{ fontSize: 11.5, color: neon.muted }}>{KIND_HELP[kind]}</Typography>
          <Stack direction="row" spacing={1}>
            {kind === 'path_word' && (
              <TextField size="small" label="only on host (optional)" value={host}
                onChange={(e) => setHost(e.target.value)} sx={{ minWidth: 260 }} />
            )}
            <TextField size="small" label="where it came from (optional)" value={note}
              onChange={(e) => setNote(e.target.value)} fullWidth />
            <Button variant="outlined" disabled={!text.trim() || add.isPending}
              onClick={() => add.mutate()}>Add</Button>
          </Stack>
          {result && <Typography sx={{ fontSize: 12, color: neon.cyan }}>{result}</Typography>}
          {add.isError && <Alert severity="error">{(add.error as Error).message}</Alert>}
        </Stack>
      )}

      <Stack direction="row" spacing={1}>
        {(['all', 'proposed', 'accepted', 'rejected'] as const).map((s) => (
          <Chip key={s} size="small" clickable
            label={s === 'all' ? `all ${leads.data?.length ?? 0}` : `${s} ${count(s)}`}
            onClick={() => setFilter(s)}
            variant={filter === s ? 'filled' : 'outlined'}
            sx={{ color: s === 'all' ? neon.cyan : STATUS_COLOUR[s] }} />
        ))}
      </Stack>

      {leads.isError && <Alert severity="error">{(leads.error as Error).message}</Alert>}
      <Table size="small">
        <TableHead>
          <TableRow>
            {['Kind', 'Value', 'Host', 'Status', 'Source', 'Note', 'When', ''].map((h) => (
              <TableCell key={h} sx={{ fontSize: 11.5, color: neon.muted }}>{h}</TableCell>
            ))}
          </TableRow>
        </TableHead>
        <TableBody>
          {rows.map((l: Lead) => (
            <TableRow key={l.id} hover>
              <TableCell sx={{ fontSize: 12 }}>{l.kind}</TableCell>
              <TableCell sx={{ fontSize: 12.5, fontFamily: 'monospace' }}>{l.value}</TableCell>
              <TableCell sx={{ fontSize: 12 }}>{l.host ?? 'all'}</TableCell>
              <TableCell sx={{ fontSize: 12, color: STATUS_COLOUR[l.status] }}>{l.status}</TableCell>
              <TableCell sx={{ fontSize: 12 }}>
                {l.source}{l.created_by ? ` · ${l.created_by}` : ''}
              </TableCell>
              <TableCell sx={{ fontSize: 12, maxWidth: 320 }}>{l.note}</TableCell>
              <TableCell sx={{ fontSize: 11.5, color: neon.muted, whiteSpace: 'nowrap' }}>
                {new Date(l.created_at).toLocaleString()}
              </TableCell>
              <TableCell sx={{ whiteSpace: 'nowrap' }}>
                {writable && l.status !== 'accepted' && (
                  <Tooltip title="Accept: the standing orders use it from the next cycle">
                    <IconButton size="small" aria-label="accept"
                      onClick={() => decide.mutate({ id: l.id, status: 'accepted' })}>
                      <CheckIcon sx={{ fontSize: 16, color: neon.green }} />
                    </IconButton>
                  </Tooltip>
                )}
                {writable && l.status !== 'rejected' && (
                  <Tooltip title="Reject: never used from now on">
                    <IconButton size="small" aria-label="reject"
                      onClick={() => decide.mutate({ id: l.id, status: 'rejected' })}>
                      <CloseIcon sx={{ fontSize: 16, color: neon.red }} />
                    </IconButton>
                  </Tooltip>
                )}
                {writable && (
                  <Tooltip title="Delete">
                    <IconButton size="small" aria-label="delete"
                      onClick={() => remove.mutate(l.id)}>
                      <DeleteIcon sx={{ fontSize: 16, color: neon.muted }} />
                    </IconButton>
                  </Tooltip>
                )}
              </TableCell>
            </TableRow>
          ))}
          {!rows.length && (
            <TableRow>
              <TableCell colSpan={8} sx={{ color: neon.muted, fontSize: 12.5 }}>
                {leads.isLoading ? 'Loading…' : 'No leads yet.'}
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </Stack>
  )
}
